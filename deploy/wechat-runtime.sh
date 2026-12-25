#!/bin/bash
# WeChat Linux Runtime installer (fixed: .state stored outside swapped INSTALL_DIR)
set -eu

INSTALL_DIR="/data/wechat"
STATE_DIR="/data/wechat-state"
STATUS_FILE="${STATE_DIR}/status.json"
VERSION_FILE="${STATE_DIR}/version"

CDN_PRIMARY="${WECHAT_CDN:-https://dldir1.qq.com/weixin/Universal/Linux}"
CDN_FALLBACK="${WECHAT_CDN_FALLBACK:-https://dldir1v6.qq.com/weixin/Universal/Linux}"
UA="Mozilla/5.0"

wechat_bin() { echo "${INSTALL_DIR}/opt/wechat/wechat"; }
is_installed() { [ -x "$(wechat_bin)" ]; }
cur_version() { [ -f "${VERSION_FILE}" ] && cat "${VERSION_FILE}" || echo ""; }

deb_filename() {
    case "$(dpkg --print-architecture 2>/dev/null)" in
        amd64) echo "WeChatLinux_x86_64.deb" ;;
        arm64) echo "WeChatLinux_arm64.deb" ;;
        *) echo "" ;;
    esac
}

write_status() {
    local phase="$1" percent="$2" message="$3"
    local installed=false
    is_installed && installed=true
    mkdir -p "${STATE_DIR}"
    cat > "${STATUS_FILE}.tmp" <<EOF
{"phase":"${phase}","percent":${percent},"installed":${installed},"version":"$(cur_version)","message":"${message}","updatedAt":$(date +%s)}
EOF
    mv -f "${STATUS_FILE}.tmp" "${STATUS_FILE}"
}

print_status() {
    if [ -f "${STATUS_FILE}" ]; then
        cat "${STATUS_FILE}"
    else
        local installed=false
        is_installed && installed=true
        echo "{\"phase\":\"idle\",\"percent\":0,\"installed\":${installed},\"version\":\"$(cur_version)\",\"message\":\"尚未安装\"}"
    fi
}

download_deb() {
    local file="$1" out="$2"
    for base in "${CDN_PRIMARY}" "${CDN_FALLBACK}"; do
        for attempt in 1 2 3; do
            if curl -fSL -C - --connect-timeout 20 --max-time 1800 \
                    --speed-limit 1024 --speed-time 60 -A "${UA}" \
                    "${base}/${file}" -o "${out}"; then
                return 0
            fi
            sleep 2
        done
    done
    return 1
}

do_install() {
    local file; file="$(deb_filename)"
    if [ -z "${file}" ]; then
        write_status "error" 0 "不支持的 CPU 架构：$(dpkg --print-architecture)"
        return 1
    fi

    mkdir -p "${INSTALL_DIR}" "${STATE_DIR}"
    write_status "downloading" 5 "开始下载微信 (${file})"

    local tmp="${STATE_DIR}/${file}"
    if [ ! -s "${tmp}" ]; then
        if ! download_deb "${file}" "${tmp}"; then
            write_status "error" 0 "下载失败（主备 CDN 均不可用）"
            return 1
        fi
    fi
    write_status "downloading" 60 "下载完成"

    if ! dpkg-deb --info "${tmp}" >/dev/null 2>&1; then
        write_status "error" 0 "下载文件校验失败（非有效 deb 包）"
        rm -f "${tmp}"
        return 1
    fi

    write_status "extracting" 70 "解压中…"
    local staging="${INSTALL_DIR}.new"
    rm -rf "${staging}"
    mkdir -p "${staging}"
    if ! dpkg-deb -x "${tmp}" "${staging}"; then
        write_status "error" 0 "解压失败"
        rm -rf "${staging}"
        return 1
    fi

    write_status "installing" 90 "原子切换安装目录…"
    local old="${INSTALL_DIR}.old"
    rm -rf "${old}" 2>/dev/null || true
    [ -d "${INSTALL_DIR}" ] && mv "${INSTALL_DIR}" "${old}" 2>/dev/null || true
    mv "${staging}" "${INSTALL_DIR}"
    rm -rf "${old}" 2>/dev/null || true

    if [ -x "${INSTALL_DIR}/opt/wechat/wechat" ]; then
        local v
        v="$(dpkg-deb -f "${tmp}" Version 2>/dev/null || echo unknown)"
        echo "${v}" > "${VERSION_FILE}"
        rm -f "${tmp}"
        write_status "done" 100 "安装完成（版本 ${v}）"
        return 0
    fi
    write_status "error" 0 "安装后找不到可执行文件"
    return 1
}

case "${1:-status}" in
    install|update) do_install ;;
    status) print_status ;;
    *) echo "Usage: $0 {install|status}"; exit 2 ;;
esac
