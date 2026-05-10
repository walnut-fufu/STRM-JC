#!/usr/bin/env bash
set -Eeuo pipefail

APP_NAME="strm-health"
APP_DIR="/opt/strm-health"
SERVICE_NAME="strm-health.service"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}"
ENV_FILE="${APP_DIR}/.env"
ARCHIVE_URL="https://hxjc.walnut.lat/jiance.tar.gz"
PORT="8765"

red() { printf "\033[31m%s\033[0m\n" "$*"; }
green() { printf "\033[32m%s\033[0m\n" "$*"; }
yellow() { printf "\033[33m%s\033[0m\n" "$*"; }
blue() { printf "\033[36m%s\033[0m\n" "$*"; }

trap 'red "脚本执行失败，请检查上方错误信息。"' ERR

need_root() {
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    red "请使用 root 权限运行：curl -fsSL https://hxjc.walnut.lat/install.sh | sudo bash"
    exit 1
  fi
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    red "缺少命令：$1"
    exit 1
  }
}

need_tty() {
  if [ ! -r /dev/tty ]; then
    red "需要在可交互的终端里运行，当前环境没有 /dev/tty。"
    exit 1
  fi
}

read_text() {
  local prompt="$1"
  local value
  need_tty
  IFS= read -r -p "${prompt}" value </dev/tty
  printf "%s" "${value}"
}

read_secret() {
  local prompt="$1"
  local value
  need_tty
  IFS= read -r -s -p "${prompt}" value </dev/tty
  printf "\n" >/dev/tty
  printf "%s" "${value}"
}

random_token() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_hex(16))'
  elif command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 16
  else
    date +%s%N | sha256sum | awk '{print substr($1,1,32)}'
  fi
}

server_ip() {
  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  if [ -z "${ip}" ]; then
    ip="服务器IP"
  fi
  printf "%s" "${ip}"
}

read_env_value() {
  local key="$1"
  if [ -f "${ENV_FILE}" ]; then
    grep -E "^${key}=" "${ENV_FILE}" | head -n 1 | cut -d= -f2- | sed "s/^'//;s/'$//;s/^\"//;s/\"$//"
  fi
}

write_env() {
  local token="$1"
  mkdir -p "${APP_DIR}"
  cat > "${ENV_FILE}" <<EOF_ENV
STRM_TOKEN='${token}'
STRM_PORT='${PORT}'
EOF_ENV
  chmod 600 "${ENV_FILE}"
}

validate_token() {
  local token="$1"
  if [[ "${token}" == *"'"* ]] || [[ "${token}" =~ [[:space:]] ]]; then
    red "访问密码/令牌不能包含空格或单引号，请重新输入。"
    return 1
  fi
  return 0
}

show_access() {
  local token
  token="$(read_env_value STRM_TOKEN || true)"
  if [ -z "${token}" ]; then
    red "未找到访问令牌，请先安装或重置令牌。"
    return 1
  fi
  green "当前访问地址："
  printf "http://%s:%s/?token=%s\n" "$(server_ip)" "${PORT}" "${token}"
  echo
  yellow "如果服务器有防火墙，请放行 ${PORT} 端口。"
}

write_manager_script() {
  cat > "${APP_DIR}/install.sh" <<'EOF_MANAGER'
#!/usr/bin/env bash
set -Eeuo pipefail

APP_DIR="/opt/strm-health"
SERVICE_NAME="strm-health.service"
ENV_FILE="${APP_DIR}/.env"
PORT="8765"

red() { printf "\033[31m%s\033[0m\n" "$*"; }
green() { printf "\033[32m%s\033[0m\n" "$*"; }
yellow() { printf "\033[33m%s\033[0m\n" "$*"; }
blue() { printf "\033[36m%s\033[0m\n" "$*"; }

trap 'red "脚本执行失败，请检查上方错误信息。"' ERR

need_root() {
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    red "请使用 root 权限运行：sudo bash ${APP_DIR}/install.sh"
    exit 1
  fi
}

need_tty() {
  if [ ! -r /dev/tty ]; then
    red "需要在可交互的终端里运行，当前环境没有 /dev/tty。"
    exit 1
  fi
}

read_text() {
  local prompt="$1"
  local value
  need_tty
  IFS= read -r -p "${prompt}" value </dev/tty
  printf "%s" "${value}"
}

read_secret() {
  local prompt="$1"
  local value
  need_tty
  IFS= read -r -s -p "${prompt}" value </dev/tty
  printf "\n" >/dev/tty
  printf "%s" "${value}"
}

random_token() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_hex(16))'
  elif command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 16
  else
    date +%s%N | sha256sum | awk '{print substr($1,1,32)}'
  fi
}

validate_token() {
  local token="$1"
  if [[ "${token}" == *"'"* ]] || [[ "${token}" =~ [[:space:]] ]]; then
    red "访问密码/令牌不能包含空格或单引号，请重新输入。"
    return 1
  fi
  return 0
}

server_ip() {
  local ip
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [ -n "${ip}" ] || ip="服务器IP"
  printf "%s" "${ip}"
}

read_env_value() {
  local key="$1"
  if [ -f "${ENV_FILE}" ]; then
    grep -E "^${key}=" "${ENV_FILE}" | head -n 1 | cut -d= -f2- | sed "s/^'//;s/'$//;s/^\"//;s/\"$//"
  fi
}

write_env() {
  local token="$1"
  cat > "${ENV_FILE}" <<EOF_ENV
STRM_TOKEN='${token}'
STRM_PORT='${PORT}'
EOF_ENV
  chmod 600 "${ENV_FILE}"
}

show_access() {
  local token
  token="$(read_env_value STRM_TOKEN || true)"
  if [ -z "${token}" ]; then
    red "未找到访问令牌，请先重置令牌。"
    return 1
  fi
  green "当前访问地址："
  printf "http://%s:%s/?token=%s\n" "$(server_ip)" "${PORT}" "${token}"
  echo
  yellow "如果服务器有防火墙，请放行 ${PORT} 端口。"
}

start_app() {
  systemctl start "${SERVICE_NAME}"
  green "已启动 ${SERVICE_NAME}"
  show_access || true
}

stop_app() {
  systemctl stop "${SERVICE_NAME}"
  green "已关闭 ${SERVICE_NAME}"
}

reset_token() {
  local token token2
  while true; do
    token="$(read_secret "请输入新的访问密码/令牌（直接回车自动生成）： ")"
    if [ -z "${token}" ]; then
      token="$(random_token)"
      break
    fi
    validate_token "${token}" || continue
    token2="$(read_secret "请再次输入确认： ")"
    if [ "${token}" = "${token2}" ]; then
      break
    fi
    red "两次输入不一致，请重新输入。"
  done
  write_env "${token}"
  systemctl restart "${SERVICE_NAME}"
  green "令牌已重置，服务已重启。"
  show_access
}

menu() {
  need_root
  while true; do
    echo
    blue "========== STRM 健康检查工具管理 =========="
    echo "1. 启动服务"
    echo "2. 关闭服务"
    echo "3. 查看当前访问令牌"
    echo "4. 重置访问令牌"
    echo "5. 重启服务"
    echo "6. 查看服务状态"
    echo "0. 退出"
    echo "=========================================="
    choice="$(read_text "请输入选项： ")"
    case "${choice}" in
      1) start_app ;;
      2) stop_app ;;
      3) show_access ;;
      4) reset_token ;;
      5) systemctl restart "${SERVICE_NAME}"; green "已重启 ${SERVICE_NAME}"; show_access || true ;;
      6) systemctl status "${SERVICE_NAME}" --no-pager ;;
      0) exit 0 ;;
      *) red "无效选项，请重新输入。" ;;
    esac
  done
}

menu "$@"
EOF_MANAGER
  chmod +x "${APP_DIR}/install.sh"
}

create_service() {
  cat > "${SERVICE_FILE}" <<EOF_SERVICE
[Unit]
Description=STRM Health Web
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=/bin/bash -lc 'exec /usr/bin/env python3 ${APP_DIR}/strm_health_web.py --host 0.0.0.0 --port "\${STRM_PORT}" --token "\${STRM_TOKEN}" --no-browser'
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF_SERVICE
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}" >/dev/null
}

download_and_extract() {
  need_cmd tar
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "${tmp}"' RETURN

  blue "正在下载项目压缩包..."
  if command -v curl >/dev/null 2>&1; then
    curl -fL "${ARCHIVE_URL}" -o "${tmp}/app.tar.gz"
  elif command -v wget >/dev/null 2>&1; then
    wget -O "${tmp}/app.tar.gz" "${ARCHIVE_URL}"
  else
    red "缺少 curl 或 wget，无法下载项目。"
    exit 1
  fi

  blue "正在解压项目..."
  mkdir -p "${tmp}/src"
  tar -xzf "${tmp}/app.tar.gz" -C "${tmp}/src"

  local main_file src_dir
  main_file="$(find "${tmp}/src" -name "strm_health_web.py" -type f | head -n 1)"
  if [ -z "${main_file}" ]; then
    red "压缩包中没有找到 strm_health_web.py，部署中止。"
    exit 1
  fi
  src_dir="$(dirname "${main_file}")"

  mkdir -p "${APP_DIR}"
  blue "正在复制文件到 ${APP_DIR} ..."
  cp -a "${src_dir}/." "${APP_DIR}/"
  chmod +x "${APP_DIR}/strm_health_web.py" 2>/dev/null || true
}

install_app() {
  need_root
  need_cmd systemctl
  need_cmd python3

  echo
  blue "STRM 媒体健康检查工具一键部署"
  echo "安装目录：${APP_DIR}"
  echo

  local token token2
  while true; do
    token="$(read_secret "请设置网页访问密码/令牌（直接回车自动生成）： ")"
    if [ -z "${token}" ]; then
      token="$(random_token)"
      break
    fi
    validate_token "${token}" || continue
    token2="$(read_secret "请再次输入确认： ")"
    if [ "${token}" = "${token2}" ]; then
      break
    fi
    red "两次输入不一致，请重新输入。"
  done

  download_and_extract
  write_env "${token}"
  write_manager_script
  create_service

  blue "正在启动服务..."
  systemctl restart "${SERVICE_NAME}"

  echo
  green "部署完成。"
  show_access
  echo
  blue "管理命令："
  echo "bash ${APP_DIR}/install.sh"
  echo "systemctl status ${SERVICE_NAME}"
}

start_app() {
  need_root
  systemctl start "${SERVICE_NAME}"
  green "已启动 ${SERVICE_NAME}"
  show_access || true
}

stop_app() {
  need_root
  systemctl stop "${SERVICE_NAME}"
  green "已关闭 ${SERVICE_NAME}"
}

reset_token() {
  need_root
  local token token2
  while true; do
    token="$(read_secret "请输入新的访问密码/令牌（直接回车自动生成）： ")"
    if [ -z "${token}" ]; then
      token="$(random_token)"
      break
    fi
    validate_token "${token}" || continue
    token2="$(read_secret "请再次输入确认： ")"
    if [ "${token}" = "${token2}" ]; then
      break
    fi
    red "两次输入不一致，请重新输入。"
  done
  write_env "${token}"
  systemctl restart "${SERVICE_NAME}"
  green "令牌已重置，服务已重启。"
  show_access
}

menu() {
  need_root
  while true; do
    echo
    blue "========== STRM 健康检查工具管理 =========="
    echo "1. 启动服务"
    echo "2. 关闭服务"
    echo "3. 查看当前访问令牌"
    echo "4. 重置访问令牌"
    echo "5. 重启服务"
    echo "6. 查看服务状态"
    echo "0. 退出"
    echo "=========================================="
    choice="$(read_text "请输入选项： ")"
    case "${choice}" in
      1) start_app ;;
      2) stop_app ;;
      3) show_access ;;
      4) reset_token ;;
      5) systemctl restart "${SERVICE_NAME}"; green "已重启 ${SERVICE_NAME}"; show_access || true ;;
      6) systemctl status "${SERVICE_NAME}" --no-pager ;;
      0) exit 0 ;;
      *) red "无效选项，请重新输入。" ;;
    esac
  done
}

main() {
  need_root

  if [ -f "${SERVICE_FILE}" ] && [ -f "${APP_DIR}/strm_health_web.py" ]; then
    menu
  else
    install_app
  fi
}

main "$@"
