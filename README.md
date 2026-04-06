# Honeypot Agent

Консольный агент для размещения honeytokens и проверки их активации.

## Структура проекта

- `cmd/agent` — entrypoint CLI.
- `internal/agent` — use-case слой (`place`, `check`, `list`), детект компрометации.
- `internal/store` — SQLite-хранилище метаданных приманок.

## Сборка и запуск

```bash
go build -o agent ./cmd/agent
./agent place --type=file --path=/tmp/secret.txt --content="password=supersecret123"
./agent check
./agent list
```

### Конфигурация путей

- `--db-path` — путь к SQLite БД.
- `--log-path` — путь к файлу активаций.
- `HONEYPOT_DB_PATH` — env для БД.
- `HONEYPOT_LOG_PATH` — env для лога.

Приоритет: **CLI-флаги > переменные окружения > значения по умолчанию**.

Примеры:

```bash
./agent --db-path ./data/honeypot.db --log-path ./logs/activations.log check
HONEYPOT_DB_PATH=./data/honeypot.db HONEYPOT_LOG_PATH=./logs/activations.log ./agent list
```

## Линтинг

Используется `golangci-lint` с конфигом `.golangci.yml`.

Запуск:

```bash
golangci-lint run ./...
```

Установка (если не установлен):

```bash
brew install golangci-lint
```

## E2E тест (cross-platform)

Тест `e2e/honeypot_e2e_test.go`:
- билдит бинарник;
- создает 4 `file` honeypot;
- выполняет сценарии delete / modify / move / untouched;
- запускает `check`;
- проверяет JSON-лог (ожидается 3 активации).

Запуск e2e:

```bash
go test ./e2e
```

## Поддерживаемые приманки

- `file` — файл с заданным содержимым.
- `credential + target=registry` — marker-файл (Linux/macOS mock реестра).
- `credential + target=browser` — marker-файл, имитирующий браузерный credential.

## Примечания

- SQLite выбран через `modernc.org/sqlite` (без CGO), чтобы проект проще собирался в CI.
- Детект чтения основан на `atime`; на некоторых файловых системах обновление `atime` может быть ограничено.
- По умолчанию лог пишется в `/var/log/honeypot/activations.log`; при нехватке прав используется `~/.honeypot/logs/activations.log`.
