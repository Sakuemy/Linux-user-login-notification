#!/usr/bin/env bash
#
# ssh-login-notify.sh
# Уведомления в Telegram об успешных и неудачных входах по SSH.
# Читает /var/log/auth.log (или journald, если файла нет).
#
# Настройки берутся из переменных окружения или из файла
# /etc/ssh-login-notify.env (см. README.md).
#
# Использование:
#   ssh-login-notify.sh           запустить мониторинг
#   ssh-login-notify.sh --test    отправить тестовое сообщение и выйти

set -u
set -o pipefail

# --------------------------------------------------------------------------
# Конфигурация
# --------------------------------------------------------------------------
CONFIG_FILE="${CONFIG_FILE:-/etc/ssh-login-notify.env}"
if [[ -r $CONFIG_FILE ]]; then
    # shellcheck disable=SC1090
    source "$CONFIG_FILE"
fi

BOT_TOKEN="${BOT_TOKEN:-}"
CHAT_ID="${CHAT_ID:-}"
TELEGRAM_API="${TELEGRAM_API:-https://api.telegram.org}"

LOG_SOURCE="${LOG_SOURCE:-auto}"          # auto | file | journal
LOG_FILE="${LOG_FILE:-/var/log/auth.log}"

NOTIFY_SUCCESS="${NOTIFY_SUCCESS:-1}"     # 1 — уведомлять об успешных входах
NOTIFY_FAILED="${NOTIFY_FAILED:-1}"       # 1 — уведомлять о неудачных попытках
FAIL_COOLDOWN="${FAIL_COOLDOWN:-60}"      # не чаще 1 сообщения с одного IP за N секунд
FAIL_MAX_PER_MIN="${FAIL_MAX_PER_MIN:-10}" # общий лимит сообщений о неудачах в минуту
SERVER_NAME="${SERVER_NAME:-$(hostname)}"

# --------------------------------------------------------------------------
# Вспомогательные функции
# --------------------------------------------------------------------------
log() { printf 'ssh-login-notify: %s\n' "$*" >&2; }
die() { log "ошибка: $*"; exit 1; }

usage() {
    sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'
}

validate_config() {
    command -v curl >/dev/null || die "не найден curl"

    [[ $BOT_TOKEN =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]] \
        || die "BOT_TOKEN не задан или имеет неверный формат (ожидается 123456:ABC...)"
    [[ $CHAT_ID =~ ^(-?[0-9]+|@[A-Za-z0-9_]+)$ ]] \
        || die "CHAT_ID не задан или имеет неверный формат (число или @channel)"
    [[ $FAIL_COOLDOWN =~ ^[0-9]+$ ]] || die "FAIL_COOLDOWN должен быть числом"
    [[ $FAIL_MAX_PER_MIN =~ ^[0-9]+$ ]] || die "FAIL_MAX_PER_MIN должен быть числом"
    case $LOG_SOURCE in
        auto|file|journal) ;;
        *) die "LOG_SOURCE должен быть auto, file или journal" ;;
    esac
}

resolve_source() {
    SOURCE=$LOG_SOURCE
    if [[ $SOURCE == auto ]]; then
        if [[ -r $LOG_FILE ]]; then
            SOURCE="file"
        elif command -v journalctl >/dev/null; then
            SOURCE="journal"
        else
            die "нет ни читаемого $LOG_FILE, ни journalctl"
        fi
    fi
    if [[ $SOURCE == file ]]; then
        [[ -r $LOG_FILE ]] || die "файл $LOG_FILE не существует или нет прав на чтение"
        command -v tail >/dev/null || die "не найден tail"
    else
        command -v journalctl >/dev/null || die "не найден journalctl"
    fi
}

# Отправка в Telegram.
#  * --data-urlencode: текст (в т.ч. имя пользователя, которое вводит атакующий)
#    не может подмешать лишние параметры запроса;
#  * токен передаётся через stdin (--config -), а не в аргументах,
#    поэтому не виден в `ps`;
#  * таймаут, чтобы недоступный Telegram не подвесил весь цикл.
send_telegram() {
    local text=$1
    printf 'url = "%s/bot%s/sendMessage"\n' "$TELEGRAM_API" "$BOT_TOKEN" |
        curl -sS --fail --max-time 10 --retry 2 --config - \
            --data-urlencode "chat_id=$CHAT_ID" \
            --data-urlencode "text=$text" \
            -o /dev/null \
        || { log "не удалось отправить сообщение в Telegram"; return 1; }
}

# --------------------------------------------------------------------------
# Ограничение частоты уведомлений о неудачных входах
# (перебор паролей — это сотни попыток в минуту; Telegram за это банит ботов)
# --------------------------------------------------------------------------
declare -A LAST_SENT=()
declare -A SUPPRESSED=()
WINDOW_START=0
WINDOW_COUNT=0
GLOBAL_SUPPRESSED=0

# Возвращает 0, если сообщение можно отправить, иначе считает его «скрытым».
fail_rate_limit_ok() {
    local ip=$1 now=$SECONDS last

    if [[ -n ${LAST_SENT[$ip]+x} ]]; then
        last=${LAST_SENT[$ip]}
        if (( now - last < FAIL_COOLDOWN )); then
            SUPPRESSED[$ip]=$(( ${SUPPRESSED[$ip]:-0} + 1 ))
            return 1
        fi
    fi

    if (( now - WINDOW_START >= 60 )); then
        WINDOW_START=$now
        WINDOW_COUNT=0
    fi
    if (( WINDOW_COUNT >= FAIL_MAX_PER_MIN )); then
        GLOBAL_SUPPRESSED=$(( GLOBAL_SUPPRESSED + 1 ))
        return 1
    fi

    # защита от бесконечного роста памяти при распределённом переборе
    if (( ${#LAST_SENT[@]} > 5000 )); then
        LAST_SENT=()
        SUPPRESSED=()
    fi

    WINDOW_COUNT=$(( WINDOW_COUNT + 1 ))
    LAST_SENT[$ip]=$now
    return 0
}

# --------------------------------------------------------------------------
# Разбор сообщений sshd
# --------------------------------------------------------------------------
# Строка auth.log: "<префикс времени и хоста> sshd[PID]: <сообщение>".
# OpenSSH >= 9.8 пишет "sshd-session[PID]". Префикс не содержит '[', поэтому
# берём первое вхождение — подделать его через имя пользователя нельзя.
PREFIX_RE='^[^[]*[[:space:]]sshd(-session)?\[[0-9]+\]:[[:space:]](.*)$'

RE_ACCEPTED='^Accepted ([^ ]+) for (.+) from ([^ ]+) port ([0-9]+)'
RE_FAILED='^Failed ([^ ]+) for (.+) from ([^ ]+) port ([0-9]+)'
# (.+) жадный, поэтому берётся ПОСЛЕДНЕЕ " from IP port N" в строке — реальное,
# даже если атакующий вписал в имя пользователя что-то похожее.

handle_message() {
    local msg=$1 method user ip now extra="" note=""

    printf -v now '%(%F %T)T' -1

    if [[ $msg =~ $RE_ACCEPTED ]]; then
        [[ $NOTIFY_SUCCESS == 1 ]] || return 0
        method=${BASH_REMATCH[1]}
        user=${BASH_REMATCH[2]}
        ip=${BASH_REMATCH[3]}
        user=${user//[[:cntrl:]]/?}; user=${user:0:64}
        send_telegram "✅ Успешный вход по SSH
Сервер: $SERVER_NAME
Пользователь: $user
IP: $ip
Метод: $method
Время: $now"
        return 0
    fi

    if [[ $msg =~ $RE_FAILED ]]; then
        [[ $NOTIFY_FAILED == 1 ]] || return 0
        method=${BASH_REMATCH[1]}
        user=${BASH_REMATCH[2]}
        ip=${BASH_REMATCH[3]}

        # sshd пишет "for invalid user NAME" для несуществующих аккаунтов
        case $user in
            "invalid user "*) user=${user#invalid user }; note=" (такого пользователя нет)" ;;
            "illegal user "*) user=${user#illegal user }; note=" (такого пользователя нет)" ;;
        esac
        user=${user//[[:cntrl:]]/?}; user=${user:0:64}
        [[ $ip =~ ^[0-9A-Za-z:.%_-]+$ ]] || ip="?"

        fail_rate_limit_ok "$ip" || return 0

        if (( ${SUPPRESSED[$ip]:-0} > 0 )); then
            extra+=$'\n'"Повторов с этого IP скрыто: ${SUPPRESSED[$ip]}"
            SUPPRESSED[$ip]=0
        fi
        if (( GLOBAL_SUPPRESSED > 0 )); then
            extra+=$'\n'"Пропущено из-за лимита частоты: $GLOBAL_SUPPRESSED"
            GLOBAL_SUPPRESSED=0
        fi

        send_telegram "⚠️ Неудачная попытка входа по SSH
Сервер: $SERVER_NAME
Пользователь: $user$note
IP: $ip
Метод: $method
Время: $now$extra"
    fi
}

process_line() {
    local line=$1
    if [[ $SOURCE == file ]]; then
        [[ $line =~ $PREFIX_RE ]] || return 0
        handle_message "${BASH_REMATCH[2]}"
    else
        # journalctl -o cat уже отдаёт только текст сообщения
        handle_message "$line"
    fi
}

stream_log() {
    if [[ $SOURCE == file ]]; then
        tail -Fn0 -- "$LOG_FILE"
    else
        journalctl -qfn0 -o cat SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session
    fi
}

# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
case ${1:-} in
    -h|--help)
        usage; exit 0 ;;
    --test)
        validate_config
        send_telegram "🔔 Тест: ssh-login-notify на сервере $SERVER_NAME работает" \
            && echo "Тестовое сообщение отправлено."
        exit $? ;;
    "") ;;
    *)
        usage; exit 2 ;;
esac

validate_config
resolve_source
log "запущен, источник логов: $SOURCE"

stream_log | while IFS= read -r line; do
    process_line "$line"
done

# До сюда доходим только если поток логов оборвался — пусть systemd перезапустит.
die "чтение логов остановилось"
