package main

import (
	"bufio"
	"context"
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
)

var (
	// === ОСНОВНЫЕ МЕТРИКИ ===

	// 1. Пользователи под которыми пытаются подключиться
	sshAttemptedUsers = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "ssh_attempted_users",
			Help: "Users who attempted to log in",
		},
		[]string{"username"},
	)

	// 2. Попытки подключений (общее количество)
	sshAuthAttempts = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ssh_auth_attempts_total",
			Help: "Total number of SSH authentication attempts",
		},
		[]string{"username", "status", "source_ip"},
	)

	// 3. IP адреса источников
	sshSourceIPs = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "ssh_source_ips",
			Help: "Source IP addresses attempting connections",
		},
		[]string{"ip_address"},
	)

	// 4. Успешные подключения
	sshSuccessfulLogins = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ssh_successful_logins_total",
			Help: "Total number of successful SSH logins",
		},
		[]string{"username", "source_ip"},
	)

	// 5. Неудачные подключения
	sshFailedLogins = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ssh_failed_logins_total",
			Help: "Total number of failed SSH logins",
		},
		[]string{"username", "source_ip"},
	)

	// === ДОПОЛНИТЕЛЬНЫЕ МЕТРИКИ ===

	// Активные соединения
	sshActiveConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "ssh_active_connections",
			Help: "Number of currently active SSH connections",
		},
	)

	// Скорость подключений
	sshConnectionsPerMinute = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "ssh_connections_per_minute",
			Help: "SSH connection attempts per minute",
		},
	)

	// Уникальные атакующие IP
	sshUniqueAttackers = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "ssh_unique_attackers",
			Help: "Number of unique attacking IP addresses",
		},
	)

	// Регулярные выражения (исправленные!)
	failedPasswordRegex   = regexp.MustCompile(`Failed password for (invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)`)
	invalidUserRegex      = regexp.MustCompile(`Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)`)
	acceptedAuthRegex     = regexp.MustCompile(`Accepted (password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)`)
	connectionClosedRegex = regexp.MustCompile(`Connection closed by (invalid user |authenticating user )?(\S+) (\d+\.\d+\.\d+\.\d+)`)

	mu                    sync.Mutex
	connectionsThisMinute int
	uniqueIPs             = make(map[string]bool)
	uniqueUsers           = make(map[string]bool)
)

func init() {
	// Регистрируем все метрики
	prometheus.MustRegister(sshAttemptedUsers)
	prometheus.MustRegister(sshAuthAttempts)
	prometheus.MustRegister(sshSourceIPs)
	prometheus.MustRegister(sshSuccessfulLogins)
	prometheus.MustRegister(sshFailedLogins)
	prometheus.MustRegister(sshActiveConnections)
	prometheus.MustRegister(sshConnectionsPerMinute)
	prometheus.MustRegister(sshUniqueAttackers)
}

// Функция для проверки, является ли IP частным
func isPrivateIP(ip string) bool {
	netIP := net.ParseIP(ip)
	if netIP == nil {
		return false
	}
	return netIP.IsPrivate() || netIP.IsLoopback()
}

func processLogLine(line string) {
	// Проверяем, что это SSH сообщение
	if !strings.Contains(line, "sshd[") {
		return
	}

	log.Printf("DEBUG: Processing SSH line: %s", line)

	mu.Lock()
	defer mu.Unlock()

	connectionsThisMinute++

	// 1. Неудачная аутентификация
	if matches := failedPasswordRegex.FindStringSubmatch(line); matches != nil {
		isInvalidUser := matches[1] != ""
		username := matches[2]
		sourceIP := matches[3]

		fmt.Printf("✓ DETECTED: Failed password - User: %s, IP: %s, Invalid: %v\n",
			username, sourceIP, isInvalidUser)

		// Обновляем метрики
		status := "failed"
		if isInvalidUser {
			status = "invalid_user"
		}

		sshAuthAttempts.WithLabelValues(username, status, sourceIP).Inc()
		sshFailedLogins.WithLabelValues(username, sourceIP).Inc()
		sshAttemptedUsers.WithLabelValues(username).Set(1)
		sshSourceIPs.WithLabelValues(sourceIP).Set(1)

		// Отслеживаем уникальные IP и пользователей
		uniqueUsers[username] = true
		uniqueIPs[sourceIP] = true

		// Считаем только публичные IP как атакующие
		if !isPrivateIP(sourceIP) {
			sshUniqueAttackers.Set(float64(len(uniqueIPs)))
		}

		return
	}

	// 2. Неверный пользователь
	if matches := invalidUserRegex.FindStringSubmatch(line); matches != nil {
		username := matches[1]
		sourceIP := matches[2]

		fmt.Printf("✓ DETECTED: Invalid user - User: %s, IP: %s\n", username, sourceIP)

		sshAuthAttempts.WithLabelValues(username, "invalid_user", sourceIP).Inc()
		sshFailedLogins.WithLabelValues(username, sourceIP).Inc()
		sshAttemptedUsers.WithLabelValues(username).Set(1)
		sshSourceIPs.WithLabelValues(sourceIP).Set(1)

		uniqueUsers[username] = true
		uniqueIPs[sourceIP] = true

		if !isPrivateIP(sourceIP) {
			sshUniqueAttackers.Set(float64(len(uniqueIPs)))
		}

		return
	}

	// 3. Успешная аутентификация
	if matches := acceptedAuthRegex.FindStringSubmatch(line); matches != nil {
		authMethod := matches[1]
		username := matches[2]
		sourceIP := matches[3]

		fmt.Printf("✓ DETECTED: Successful login - User: %s, IP: %s, Method: %s\n",
			username, sourceIP, authMethod)

		sshAuthAttempts.WithLabelValues(username, "success", sourceIP).Inc()
		sshSuccessfulLogins.WithLabelValues(username, sourceIP).Inc()
		sshActiveConnections.Inc()

		return
	}

	// 4. Закрытие соединения
	if matches := connectionClosedRegex.FindStringSubmatch(line); matches != nil {
		username := matches[2]
		sourceIP := matches[3]

		fmt.Printf("✓ DETECTED: Connection closed - User: %s, IP: %s\n", username, sourceIP)

		sshActiveConnections.Dec()
		return
	}

	// Если дошли сюда и строка содержит sshd, но не распарсилась - логируем
	fmt.Printf("⚠️  UNPARSED SSH line: %s\n", line)
}

// Функция для чтения файла с правильным отслеживанием позиции
func tailFile(ctx context.Context, filename string) error {
	log.Printf("Starting to tail file: %s", filename)

	var file *os.File
	var err error
	var position int64 = 0

	// Открываем файл
	openFile := func() error {
		file, err = os.Open(filename)
		if err != nil {
			return fmt.Errorf("failed to open file: %v", err)
		}

		// Получаем размер файла
		info, err := file.Stat()
		if err != nil {
			return fmt.Errorf("failed to stat file: %v", err)
		}

		// Если файл уменьшился (был перезаписан), начинаем с начала
		if info.Size() < position {
			position = 0
		}

		// Переходим на последнюю позицию
		_, err = file.Seek(position, 0)
		if err != nil {
			return fmt.Errorf("failed to seek: %v", err)
		}

		return nil
	}

	if err := openFile(); err != nil {
		return err
	}
	defer file.Close()

	reader := bufio.NewReader(file)

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			// Читаем строку
			line, err := reader.ReadString('\n')
			if err != nil {
				// Если EOF, ждем и продолжаем
				if err.Error() == "EOF" {
					time.Sleep(100 * time.Millisecond)

					// Проверяем, не был ли файл переименован
					if _, err := os.Stat(filename); os.IsNotExist(err) {
						log.Printf("File %s was removed, reopening...", filename)
						file.Close()
						time.Sleep(1 * time.Second)

						for i := 0; i < 10; i++ {
							if err := openFile(); err == nil {
								reader = bufio.NewReader(file)
								break
							}
							time.Sleep(2 * time.Second)
						}
					}

					// Получаем текущую позицию
					position, _ = file.Seek(0, 1)
					continue
				}

				// Другая ошибка
				log.Printf("Error reading file: %v", err)
				time.Sleep(1 * time.Second)
				continue
			}

			// Обрабатываем строку
			if line != "" {
				processLogLine(strings.TrimSpace(line))
			}

			// Обновляем позицию
			position, _ = file.Seek(0, 1)
		}
	}
}

// Функция для обновления скорости подключений
func updateMetrics(ctx context.Context) {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			mu.Lock()
			sshConnectionsPerMinute.Set(float64(connectionsThisMinute))
			connectionsThisMinute = 0
			mu.Unlock()

			log.Printf("Metrics updated: connections_per_minute reset")
		}
	}
}

func main() {
	logFile := "/var/log/auth.log"

	// Проверяем доступ к файлу
	if _, err := os.Stat(logFile); err != nil {
		log.Fatalf("Cannot access log file %s: %v", logFile, err)
	}

	log.Printf("=== SSH Exporter Starting ===")
	log.Printf("Log file: %s", logFile)
	log.Printf("Listening on: :9111")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Запускаем обновление метрик
	go updateMetrics(ctx)

	// Запускаем чтение лог файла
	go func() {
		if err := tailFile(ctx, logFile); err != nil {
			log.Fatalf("Failed to tail log file: %v", err)
		}
	}()

	// HTTP сервер
	http.Handle("/metrics", promhttp.Handler())

	http.HandleFunc("/debug", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		w.Header().Set("Content-Type", "text/plain")

		fmt.Fprintf(w, "=== SSH Exporter Debug Info ===\n")
		fmt.Fprintf(w, "Log file: %s\n", logFile)
		fmt.Fprintf(w, "Unique IP addresses: %d\n", len(uniqueIPs))
		fmt.Fprintf(w, "Unique users: %d\n", len(uniqueUsers))
		fmt.Fprintf(w, "Connections this minute: %d\n", connectionsThisMinute)

		fmt.Fprintf(w, "\n=== Recent IPs ===\n")
		for ip := range uniqueIPs {
			fmt.Fprintf(w, "- %s\n", ip)
		}

		fmt.Fprintf(w, "\n=== Recent Users ===\n")
		for user := range uniqueUsers {
			fmt.Fprintf(w, "- %s\n", user)
		}
	})

	http.HandleFunc("/test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")

		// Тестовая строка из ваших логов
		testLine := `2025-12-12T11:58:16.007011+00:00 6192149-we09073 sshd[77999]: Failed password for invalid user docker from 206.189.100.189 port 40056 ssh2`

		fmt.Fprintf(w, "Testing regex patterns:\n")
		fmt.Fprintf(w, "Test line: %s\n\n", testLine)

		if matches := failedPasswordRegex.FindStringSubmatch(testLine); matches != nil {
			fmt.Fprintf(w, "✓ failedPasswordRegex MATCHED!\n")
			fmt.Fprintf(w, "  isInvalidUser: '%s'\n", matches[1])
			fmt.Fprintf(w, "  username: '%s'\n", matches[2])
			fmt.Fprintf(w, "  sourceIP: '%s'\n", matches[3])
		} else {
			fmt.Fprintf(w, "✗ failedPasswordRegex NOT MATCHED\n")
		}

		fmt.Fprintf(w, "\n---\n")

		// Проверка существования файла
		if _, err := os.Stat(logFile); err == nil {
			fmt.Fprintf(w, "✓ Log file exists: %s\n", logFile)
		} else {
			fmt.Fprintf(w, "✗ Log file error: %v\n", err)
		}
	})

	// Добавляем тестовую метрику чтобы убедиться что Prometheus работает
	go func() {
		time.Sleep(2 * time.Second)
		mu.Lock()
		sshAuthAttempts.WithLabelValues("test_user", "test_status", "127.0.0.1").Inc()
		mu.Unlock()
		log.Printf("Test metric added")
	}()

	log.Printf("Starting HTTP server on :9111")

	if err := http.ListenAndServe(":9111", nil); err != nil {
		log.Fatalf("Failed to start HTTP server: %v", err)
	}
}
