package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"gopkg.in/yaml.v3"
)

// Конфигурация приложения
type Config struct {
	LogPath     string   `yaml:"log_path"`
	ListenAddr  string   `yaml:"listen_addr"`
	IgnoreIPs   []string `yaml:"ignore_ips"`
	IgnoreUsers []string `yaml:"ignore_users"`
}

// Prometheus метрики
type SSHMetrics struct {
	// Основные метрики
	authAttempts     *prometheus.CounterVec
	successfulLogins *prometheus.CounterVec
	failedLogins     *prometheus.CounterVec

	// Метрики по пользователям
	attemptedUsers    *prometheus.GaugeVec
	userLoginAttempts *prometheus.CounterVec

	// Метрики по IP
	sourceIPs       *prometheus.GaugeVec
	ipLoginAttempts *prometheus.CounterVec

	// Дополнительные полезные метрики
	activeConnections  prometheus.Gauge
	connectionRate     prometheus.Gauge
	uniqueAttackers24h prometheus.Gauge

	// Метрики времени
	lastFailedAttempt  *prometheus.GaugeVec
	lastSuccessAttempt *prometheus.GaugeVec

	// Метрики для аномалий
	rapidAttempts    *prometheus.CounterVec
	passwordSpraying *prometheus.CounterVec
}

var (
	config  Config
	metrics SSHMetrics
	mu      sync.RWMutex

	// Кэши и счетчики
	uniqueUsers24h   = make(map[string]time.Time)
	uniqueIPs24h     = make(map[string]time.Time)
	passwordAttempts = make(map[string]map[string]int) // ip -> user -> attempts
	lastAttemptTime  = make(map[string]time.Time)

	// Регулярные выражения для парсинга логов
	authFailedRegex       = regexp.MustCompile(`sshd.*Failed (password|publickey) for (invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)`)
	authSuccessRegex      = regexp.MustCompile(`sshd.*Accepted (password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)`)
	invalidUserRegex      = regexp.MustCompile(`sshd.*Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)`)
	connectionOpenedRegex = regexp.MustCompile(`sshd.*pam_unix\(sshd:session\): session opened for user (\S+)`)
	connectionClosedRegex = regexp.MustCompile(`sshd.*pam_unix\(sshd:session\): session closed for user (\S+)`)
	protocolMismatchRegex = regexp.MustCompile(`sshd.*protocol version mismatch`)

	// Активные соединения
	activeSessions = make(map[string]SSHSession)
)

type SSHSession struct {
	Username  string
	SourceIP  string
	StartTime time.Time
}

func initMetrics() {
	metrics = SSHMetrics{
		// 1. Общие попытки аутентификации
		authAttempts: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ssh_auth_attempts_total",
				Help: "Total number of SSH authentication attempts",
			},
			[]string{"type", "status"}, // type: password/publickey, status: success/failed/invalid
		),

		// 2. Успешные подключения
		successfulLogins: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ssh_successful_logins_total",
				Help: "Total number of successful SSH logins",
			},
			[]string{"username", "source_ip", "method"},
		),

		// 3. Неудачные подключения
		failedLogins: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ssh_failed_logins_total",
				Help: "Total number of failed SSH logins",
			},
			[]string{"username", "source_ip", "method"},
		),

		// 4. Уникальные пользователи (за последние 24 часа)
		attemptedUsers: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "ssh_unique_users_24h",
				Help: "Number of unique usernames attempted in last 24 hours",
			},
			[]string{"username"},
		),

		// 5. Попытки входа по пользователям
		userLoginAttempts: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ssh_user_login_attempts_total",
				Help: "Login attempts per username",
			},
			[]string{"username"},
		),

		// 6. IP адреса источников
		sourceIPs: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "ssh_source_ips_24h",
				Help: "Source IP addresses attempting connections in last 24 hours",
			},
			[]string{"ip_address", "type"}, // type: attacker/legitimate
		),

		// 7. Попытки входа по IP
		ipLoginAttempts: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ssh_ip_login_attempts_total",
				Help: "Login attempts per source IP",
			},
			[]string{"ip_address"},
		),

		// 8. Активные соединения
		activeConnections: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "ssh_active_connections",
				Help: "Number of currently active SSH connections",
			},
		),

		// 9. Скорость подключений (последняя минута)
		connectionRate: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "ssh_connection_attempts_per_minute",
				Help: "SSH connection attempts per minute",
			},
		),

		// 10. Уникальные атакующие IP (24 часа)
		uniqueAttackers24h: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "ssh_unique_attackers_24h",
				Help: "Number of unique attacking IP addresses in last 24 hours",
			},
		),

		// 11. Время последней неудачной попытки
		lastFailedAttempt: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "ssh_last_failed_attempt_timestamp",
				Help: "Unix timestamp of last failed login attempt",
			},
			[]string{"ip_address"},
		),

		// 12. Время последней успешной попытки
		lastSuccessAttempt: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "ssh_last_success_attempt_timestamp",
				Help: "Unix timestamp of last successful login",
			},
			[]string{"username"},
		),

		// 13. Быстрые/подозрительные попытки
		rapidAttempts: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ssh_rapid_attempts_total",
				Help: "Rapid SSH attempts (more than 5 per minute from single IP)",
			},
			[]string{"ip_address"},
		),

		// 14. Password spraying detection
		passwordSpraying: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ssh_password_spraying_attempts_total",
				Help: "Password spraying attempts (multiple users from same IP)",
			},
			[]string{"ip_address"},
		),
	}

	// Регистрация всех метрик
	prometheus.MustRegister(metrics.authAttempts)
	prometheus.MustRegister(metrics.successfulLogins)
	prometheus.MustRegister(metrics.failedLogins)
	prometheus.MustRegister(metrics.attemptedUsers)
	prometheus.MustRegister(metrics.userLoginAttempts)
	prometheus.MustRegister(metrics.sourceIPs)
	prometheus.MustRegister(metrics.ipLoginAttempts)
	prometheus.MustRegister(metrics.activeConnections)
	prometheus.MustRegister(metrics.connectionRate)
	prometheus.MustRegister(metrics.uniqueAttackers24h)
	prometheus.MustRegister(metrics.lastFailedAttempt)
	prometheus.MustRegister(metrics.lastSuccessAttempt)
	prometheus.MustRegister(metrics.rapidAttempts)
	prometheus.MustRegister(metrics.passwordSpraying)
}

func loadConfig(filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return err
	}

	err = yaml.Unmarshal(data, &config)
	if err != nil {
		return err
	}

	// Значения по умолчанию
	if config.LogPath == "" {
		config.LogPath = "/var/log/auth.log"
	}
	if config.ListenAddr == "" {
		config.ListenAddr = ":9111"
	}

	return nil
}

func shouldIgnore(ip, user string) bool {
	for _, ignoreIP := range config.IgnoreIPs {
		if ip == ignoreIP {
			return true
		}
	}

	for _, ignoreUser := range config.IgnoreUsers {
		if user == ignoreUser {
			return true
		}
	}

	return false
}

// Базовая классификация IP (без внешних сервисов)
func classifyIP(ip string) string {
	netIP := net.ParseIP(ip)
	if netIP == nil {
		return "invalid"
	}

	if netIP.IsLoopback() {
		return "loopback"
	}

	if netIP.IsPrivate() {
		return "private"
	}

	if netIP.IsUnspecified() {
		return "unspecified"
	}

	if netIP.To4() == nil && netIP.To16() != nil {
		return "ipv6"
	}

	return "public"
}

func cleanupOldEntries() {
	mu.Lock()
	defer mu.Unlock()

	now := time.Now()
	twentyFourHoursAgo := now.Add(-24 * time.Hour)

	// Очищаем старые записи пользователей
	for user, timestamp := range uniqueUsers24h {
		if timestamp.Before(twentyFourHoursAgo) {
			delete(uniqueUsers24h, user)
			metrics.attemptedUsers.WithLabelValues(user).Set(0)
		}
	}

	// Очищаем старые записи IP
	for ip, timestamp := range uniqueIPs24h {
		if timestamp.Before(twentyFourHoursAgo) {
			delete(uniqueIPs24h, ip)
			metrics.sourceIPs.WithLabelValues(ip, "attacker").Set(0)
		}
	}

	// Обновляем счетчик уникальных атакеров
	attackerCount := 0
	for ip := range uniqueIPs24h {
		if classifyIP(ip) == "public" {
			attackerCount++
		}
	}
	metrics.uniqueAttackers24h.Set(float64(attackerCount))
}

func detectRapidAttempts(ip string) {
	mu.Lock()
	defer mu.Unlock()

	now := time.Now()

	if lastTime, exists := lastAttemptTime[ip]; exists {
		// Если менее чем за 10 секунд - считаем быстрой попыткой
		if now.Sub(lastTime) < 10*time.Second {
			metrics.rapidAttempts.WithLabelValues(ip).Inc()
		}
	}

	lastAttemptTime[ip] = now
}

func detectPasswordSpraying(ip, username string) {
	mu.Lock()
	defer mu.Unlock()

	if _, exists := passwordAttempts[ip]; !exists {
		passwordAttempts[ip] = make(map[string]int)
	}

	passwordAttempts[ip][username]++

	// Если с одного IP попробовали много разных пользователей
	if len(passwordAttempts[ip]) > 3 {
		metrics.passwordSpraying.WithLabelValues(ip).Inc()
	}
}

func processLogLine(line string) {
	mu.Lock()
	defer mu.Unlock()

	now := time.Now()

	// 1. Неудачная аутентификация
	if matches := authFailedRegex.FindStringSubmatch(line); matches != nil {
		authMethod := matches[1] // password или publickey
		isInvalidUser := matches[2] != ""
		username := matches[3]
		sourceIP := matches[4]

		if shouldIgnore(sourceIP, username) {
			return
		}

		// Классификация IP
		ipType := classifyIP(sourceIP)

		// Обновляем уникальные пользователи (24 часа)
		uniqueUsers24h[username] = now
		metrics.attemptedUsers.WithLabelValues(username).Set(1)

		// Обновляем уникальные IP (24 часа)
		uniqueIPs24h[sourceIP] = now
		ipCategory := "attacker"
		if ipType == "private" || ipType == "loopback" {
			ipCategory = "legitimate"
		}
		metrics.sourceIPs.WithLabelValues(sourceIP, ipCategory).Set(1)

		// Обновляем счетчики
		status := "failed"
		if isInvalidUser {
			status = "invalid_user"
		}

		metrics.authAttempts.WithLabelValues(authMethod, status).Inc()
		metrics.failedLogins.WithLabelValues(username, sourceIP, authMethod).Inc()
		metrics.userLoginAttempts.WithLabelValues(username).Inc()
		metrics.ipLoginAttempts.WithLabelValues(sourceIP).Inc()

		// Время последней неудачной попытки
		metrics.lastFailedAttempt.WithLabelValues(sourceIP).Set(float64(now.Unix()))

		// Детекция аномалий
		go detectRapidAttempts(sourceIP)
		go detectPasswordSpraying(sourceIP, username)

		return
	}

	// 2. Успешная аутентификация
	if matches := authSuccessRegex.FindStringSubmatch(line); matches != nil {
		authMethod := matches[1]
		username := matches[2]
		sourceIP := matches[3]

		if shouldIgnore(sourceIP, username) {
			return
		}

		metrics.authAttempts.WithLabelValues(authMethod, "success").Inc()
		metrics.successfulLogins.WithLabelValues(username, sourceIP, authMethod).Inc()
		metrics.lastSuccessAttempt.WithLabelValues(username).Set(float64(now.Unix()))

		// Создаем запись об активной сессии
		sessionKey := fmt.Sprintf("%s@%s", username, sourceIP)
		activeSessions[sessionKey] = SSHSession{
			Username:  username,
			SourceIP:  sourceIP,
			StartTime: now,
		}

		metrics.activeConnections.Inc()

		return
	}

	// 4. Закрытие сессии
	if matches := connectionClosedRegex.FindStringSubmatch(line); matches != nil {
		username := matches[1]

		// Уменьшаем счетчик активных соединений
		for key, session := range activeSessions {
			if session.Username == username {
				delete(activeSessions, key)
				metrics.activeConnections.Dec()
				break
			}
		}

		return
	}

	// 5. Несоответствие версии протокола
	if protocolMismatchRegex.MatchString(line) {
		metrics.authAttempts.WithLabelValues("protocol", "mismatch").Inc()
		return
	}

	// 6. Неверный пользователь
	if matches := invalidUserRegex.FindStringSubmatch(line); matches != nil {
		username := matches[1]
		sourceIP := matches[2]

		if shouldIgnore(sourceIP, username) {
			return
		}

		uniqueUsers24h[username] = now
		metrics.attemptedUsers.WithLabelValues(username).Set(1)
		metrics.authAttempts.WithLabelValues("password", "invalid_user").Inc()

		return
	}
}

func tailLogFile(ctx context.Context, filepath string) error {
	file, err := os.Open(filepath)
	if err != nil {
		return err
	}
	defer file.Close()

	// Перемещаемся в конец файла
	_, err = file.Seek(0, 2)
	if err != nil {
		return err
	}

	scanner := bufio.NewScanner(file)
	var attemptsLastMinute int

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			if scanner.Scan() {
				line := scanner.Text()
				if strings.Contains(line, "sshd") {
					processLogLine(line)
					attemptsLastMinute++
				}
			} else {
				// Если достигнут конец файла, ждем и проверяем снова
				time.Sleep(100 * time.Millisecond)

				// Обновляем скорость подключений каждую минуту
				go func() {
					time.Sleep(60 * time.Second)
					mu.Lock()
					metrics.connectionRate.Set(float64(attemptsLastMinute))
					attemptsLastMinute = 0
					mu.Unlock()
				}()

				// Проверяем, не был ли файл переименован/удален
				if _, err := os.Stat(filepath); os.IsNotExist(err) {
					file.Close()
					// Пытаемся переоткрыть файл
					for i := 0; i < 10; i++ {
						if newFile, err := os.Open(filepath); err == nil {
							file = newFile
							scanner = bufio.NewScanner(file)
							break
						}
						time.Sleep(1 * time.Second)
					}
				}
			}
		}
	}
}

func periodicCleanup(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cleanupOldEntries()
		}
	}
}

func main() {
	// Загрузка конфигурации
	if err := loadConfig("config.yaml"); err != nil {
		log.Printf("Warning: Could not load config file: %v. Using defaults.", err)
	}

	// Инициализация метрик
	initMetrics()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Запуск периодической очистки
	go periodicCleanup(ctx)

	// Запуск мониторинга лог файла
	go func() {
		if err := tailLogFile(ctx, config.LogPath); err != nil {
			log.Fatalf("Failed to tail log file: %v", err)
		}
	}()

	// Настройка HTTP сервера для Prometheus
	http.Handle("/metrics", promhttp.Handler())
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})
	http.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		defer mu.RUnlock()

		stats := map[string]interface{}{
			"unique_users_24h": len(uniqueUsers24h),
			"unique_ips_24h":   len(uniqueIPs24h),
			"active_sessions":  len(activeSessions),
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(stats)
	})

	log.Printf("Starting SSH metrics exporter on %s", config.ListenAddr)
	log.Printf("Monitoring log file: %s", config.LogPath)
	log.Printf("Ignoring IPs: %v", config.IgnoreIPs)
	log.Printf("Ignoring users: %v", config.IgnoreUsers)

	if err := http.ListenAndServe(config.ListenAddr, nil); err != nil {
		log.Fatalf("Failed to start HTTP server: %v", err)
	}
}
