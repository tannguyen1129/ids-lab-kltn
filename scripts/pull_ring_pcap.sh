#!/usr/bin/env bash
set -euo pipefail

TARGET_HOST="172.31.42.4"
TARGET_USER="root"
RING_DIR="/var/capture/ring"

BASE_DIR="/opt/ids-lab"
STATE_DIR="${BASE_DIR}/state"
INCOMING_DIR="${BASE_DIR}/pcap/incoming"

mkdir -p "${STATE_DIR}" "${INCOMING_DIR}"

LAST_FILE_STATE="${STATE_DIR}/last_pulled_ring_file.txt"

# Lấy file closed gần nhất: file thứ 2 mới nhất
LATEST_CLOSED="$(ssh ${TARGET_USER}@${TARGET_HOST} "ls -1t ${RING_DIR}/*.pcap 2>/dev/null | sed -n '2p'")"

if [[ -z "${LATEST_CLOSED}" ]]; then
  echo "[INFO] No closed ring pcap found yet."
  exit 0
fi

LAST_PULLED=""
if [[ -f "${LAST_FILE_STATE}" ]]; then
  LAST_PULLED="$(cat "${LAST_FILE_STATE}")"
fi

if [[ "${LATEST_CLOSED}" == "${LAST_PULLED}" ]]; then
  echo "[INFO] No new closed pcap to pull."
  exit 0
fi

BASENAME="$(basename "${LATEST_CLOSED}")"
RUN_ID="auto_${BASENAME%.pcap}"
DEST_PCAP="${INCOMING_DIR}/${RUN_ID}.pcap"
DEST_META="${INCOMING_DIR}/${RUN_ID}.meta.json"

echo "[INFO] Pulling ${LATEST_CLOSED} -> ${DEST_PCAP}"
scp "${TARGET_USER}@${TARGET_HOST}:${LATEST_CLOSED}" "${DEST_PCAP}"

PCAP_SIZE="$(stat -c '%s' "${DEST_PCAP}")"
PACKET_COUNT="$(tcpdump -nn -r "${DEST_PCAP}" 2>/dev/null | wc -l | tr -d ' ')"
NOW_ISO="$(date '+%Y-%m-%d %H:%M:%S')"

cat > "${DEST_META}" <<EOF
{
  "run_id": "${RUN_ID}",
  "scenario": "AutoCapture",
  "src_ip": "172.31.42.5",
  "dst_ip": "172.31.42.4",
  "pcap_file": "$(basename "${DEST_PCAP}")",
  "pcap_size_bytes": ${PCAP_SIZE},
  "packet_count": ${PACKET_COUNT},
  "t_scp_end": "${NOW_ISO}"
}
EOF

echo "${LATEST_CLOSED}" > "${LAST_FILE_STATE}"
echo "[OK] Pulled and queued: ${DEST_PCAP}"
