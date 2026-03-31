#!/usr/bin/env bash
set -euo pipefail

# Usage:
# collect_run_pcap.sh RUN_ID SCENARIO START_ISO END_ISO SRC_IP DST_IP
#
# Example:
# collect_run_pcap.sh recon_ps_01 Recon-PortScan "2026-03-31 18:20:10" "2026-03-31 18:20:25" 172.31.42.5 172.31.42.4

RUN_ID="${1:?RUN_ID required}"
SCENARIO="${2:?SCENARIO required}"
START_ISO="${3:?START_ISO required}"
END_ISO="${4:?END_ISO required}"
SRC_IP="${5:?SRC_IP required}"
DST_IP="${6:?DST_IP required}"

TARGET_HOST="172.31.42.4"
TARGET_USER="root"
TARGET_RING_DIR="/var/capture/ring"

BASE_DIR="/opt/ids-lab"
TMP_DIR="${BASE_DIR}/experiments/tmp/${RUN_ID}"
INCOMING_DIR="${BASE_DIR}/pcap/incoming"

mkdir -p "${TMP_DIR}" "${INCOMING_DIR}"
rm -f "${TMP_DIR}"/* || true

echo "[*] Pull latest ring files from target..."
ssh ${TARGET_USER}@${TARGET_HOST} "ls -1t ${TARGET_RING_DIR}/*.pcap | head -n 5" > "${TMP_DIR}/latest_files.txt"

while IFS= read -r f; do
  [ -n "$f" ] && scp "${TARGET_USER}@${TARGET_HOST}:${f}" "${TMP_DIR}/"
done < "${TMP_DIR}/latest_files.txt"

echo "[*] Merge candidate pcaps..."
mergecap -w "${TMP_DIR}/merged.pcap" "${TMP_DIR}"/*.pcap

echo "[*] Clip exact run window..."
editcap -A "${START_ISO}" -B "${END_ISO}" "${TMP_DIR}/merged.pcap" "${INCOMING_DIR}/${RUN_ID}.pcap"

PCAP_SIZE=$(stat -c '%s' "${INCOMING_DIR}/${RUN_ID}.pcap")
PACKET_COUNT=$(tcpdump -nn -r "${INCOMING_DIR}/${RUN_ID}.pcap" 2>/dev/null | wc -l | tr -d ' ')

cat > "${INCOMING_DIR}/${RUN_ID}.meta.json" <<EOF
{
  "run_id": "${RUN_ID}",
  "scenario": "${SCENARIO}",
  "src_ip": "${SRC_IP}",
  "dst_ip": "${DST_IP}",
  "pcap_file": "${RUN_ID}.pcap",
  "pcap_size_bytes": ${PCAP_SIZE},
  "packet_count": ${PACKET_COUNT},
  "t_attack_start": "${START_ISO}",
  "t_scp_end": "${END_ISO}"
}
EOF

echo "[+] Done:"
echo "    ${INCOMING_DIR}/${RUN_ID}.pcap"
echo "    ${INCOMING_DIR}/${RUN_ID}.meta.json"
