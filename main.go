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
	LogFormat   string   `yaml:"log_format"` // systemd или syslog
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

	// Дополнительные метрики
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
	passwordAttempts = make(map[string]map[string]int)
	lastAttemptTime  = make(map[string]time.Time)

	// Регулярные выражения для парсинга логов с timestamp
	// Новые регулярки для формата: 2025-12-12T11:58:16.007011+00:00 hostname sshd[pid]: ...
	authFailedRegex       = regexp.MustCompile(`Failed password for (invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)`)
	authSuccessRegex      = regexp.MustCompile(`Accepted (password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)`)
	invalidUserRegex      = regexp.MustCompile(`Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)`)
	connectionClosedRegex = regexp.MustCompile(`Connection closed by (invalid user |authenticating user )?(\S+) (\d+\.\d+\.\d+\.\d+)`)
	connectionOpenedRegex = regexp.MustCompile(`pam_unix\(sshd:session\): session opened for user (\S+)`)
	sessionClosedRegex    = regexp.MustCompile(`pam_unix\(sshd:session\): session closed for user (\S+)`)
	authFailureRegex      = regexp.MustCompile(`authentication failure.*rhost=(\d+\.\d+\.\d+\.\d+)`)

	// Для systemd journal (ваш формат)
	systemdAuthFailedRegex  = regexp.MustCompile(`sshd\[\d+\]: Failed password for (invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)`)
	systemdInvalidUserRegex = regexp.MustCompile(`sshd\[\d+\]: Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)`)
	systemdAuthSuccessRegex = regexp.MustCompile(`sshd\[\d+\]: Accepted (password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)`)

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
			[]string{"type", "status"},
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
			[]string{"ip_address", "type"},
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
	if config.LogFormat == "" {
		config.LogFormat = "systemd" // предполагаем systemd формат по умолчанию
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

	return "public"
}

func parseSystemdLogLine(line string) {
	mu.Lock()
	defer mu.Unlock()

	now := time.Now()

	// Ищем sshd сообщения
	if !strings.Contains(line, "sshd[") {
		return
	}

	// 1. Неудачная аутентификация по паролю
	if matches := systemdAuthFailedRegex.FindStringSubmatch(line); matches != nil {
		isInvalidUser := matches[1] != ""
		username := matches[2]
		sourceIP := matches[3]

		if shouldIgnore(sourceIP, username) {
			return
		}

		// Обновляем уникальные пользователи
		uniqueUsers24h[username] = now
		metrics.attemptedUsers.WithLabelValues(username).Set(1)

		// Обновляем уникальные IP
		uniqueIPs24h[sourceIP] = now
		ipType := classifyIP(sourceIP)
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

		metrics.authAttempts.WithLabelValues("password", status).Inc()
		metrics.failedLogins.WithLabelValues(username, sourceIP, "password").Inc()
		metrics.userLoginAttempts.WithLabelValues(username).Inc()
		metrics.ipLoginAttempts.WithLabelValues(sourceIP).Inc()
		metrics.lastFailedAttempt.WithLabelValues(sourceIP).Set(float64(now.Unix()))

		return
	}

	// 2. Неверный пользователь
	if matches := systemdInvalidUserRegex.FindStringSubmatch(line); matches != nil {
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

	// 3. Успешная аутентификация
	if matches := systemdAuthSuccessRegex.FindStringSubmatch(line); matches != nil {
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

	// 4. Закрытие соединения
	if matches := connectionClosedRegex.FindStringSubmatch(line); matches != nil {
		// matches[1] может быть "invalid user " или "authenticating user "
		username := matches[2]
		sourceIP := matches[3]

		// Уменьшаем счетчик активных соединений
		sessionKey := fmt.Sprintf("%s@%s", username, sourceIP)
		if _, exists := activeSessions[sessionKey]; exists {
			delete(activeSessions, sessionKey)
			metrics.activeConnections.Dec()
		}

		return
	}

	// 6. Закрытие сессии (PAM)
	if matches := sessionClosedRegex.FindStringSubmatch(line); matches != nil {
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

	// 7. Authentication failure (общий)
	if matches := authFailureRegex.FindStringSubmatch(line); matches != nil {
		sourceIP := matches[1]

		// Увеличиваем общий счетчик неудачных попыток
		metrics.authAttempts.WithLabelValues("unknown", "failed").Inc()
		metrics.ipLoginAttempts.WithLabelValues(sourceIP).Inc()

		return
	}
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
			metrics.sourceIPs.DeleteLabelValues(ip, "attacker")
			metrics.sourceIPs.DeleteLabelValues(ip, "legitimate")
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

func tailLogFile(ctx context.Context, filepath string) error {
	log.Printf("Starting to monitor log file: %s", filepath)

	file, err := os.Open(filepath)
	if err != nil {
		return fmt.Errorf("failed to open log file: %v", err)
	}
	defer file.Close()

	// Перемещаемся в конец файла
	_, err = file.Seek(0, 2)
	if err != nil {
		return fmt.Errorf("failed to seek to end of file: %v", err)
	}

	scanner := bufio.NewScanner(file)
	var attemptsLastMinute int
	rateTicker := time.NewTicker(60 * time.Second)

	defer rateTicker.Stop()

	// Горутина для обновления скорости подключений
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-rateTicker.C:
				mu.Lock()
				metrics.connectionRate.Set(float64(attemptsLastMinute))
				attemptsLastMinute = 0
				mu.Unlock()
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			if scanner.Scan() {
				line := scanner.Text()
				parseSystemdLogLine(line)
				attemptsLastMinute++
			} else {
				// Если достигнут конец файла, ждем
				time.Sleep(500 * time.Millisecond)

				// Проверяем, не был ли файл переименован/удален
				if _, err := os.Stat(filepath); os.IsNotExist(err) {
					log.Printf("Log file %s was removed, trying to reopen", filepath)
					file.Close()

					// Пытаемся переоткрыть файл
					for i := 0; i < 30; i++ {
						time.Sleep(2 * time.Second)
						if newFile, err := os.Open(filepath); err == nil {
							file = newFile
							scanner = bufio.NewScanner(file)
							log.Printf("Successfully reopened log file")
							break
						}
						log.Printf("Failed to reopen log file, attempt %d/30", i+1)
					}
				} else if err := scanner.Err(); err != nil {
					log.Printf("Scanner error: %v, reopening file", err)
					file.Close()
					if newFile, err := os.Open(filepath); err == nil {
						file = newFile
						scanner = bufio.NewScanner(file)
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

	log.Printf("Starting SSH Monitor")
	log.Printf("Log file: %s", config.LogPath)
	log.Printf("Listen address: %s", config.ListenAddr)
	log.Printf("Log format: %s", config.LogFormat)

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

	http.HandleFunc("/debug", func(w http.ResponseWriter, r *http.Request) {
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

	log.Printf("Starting HTTP server on %s", config.ListenAddr)

	if err := http.ListenAndServe(config.ListenAddr, nil); err != nil {
		log.Fatalf("Failed to start HTTP server: %v", err)
	}
}
