#!/usr/bin/env bash
# ARGUS — GCP VM Deployment Script
# Usage: bash dashboard/deploy-gcp.sh --instance=argus-vm --zone=us-central1-a
# Add --create to create a new VM

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
if [ -f "$REPO_ROOT/.env" ]; then set -a; source "$REPO_ROOT/.env"; set +a; fi

INSTANCE_NAME="${GCP_INSTANCE:-argus-vm}"
ZONE="${GCP_ZONE:-us-central1-a}"
PROJECT="${GCP_PROJECT:-}"
MACHINE_TYPE="${GCP_MACHINE_TYPE:-e2-medium}"
PORT="${PORT:-3000}"
CREATE_VM=false

for arg in "$@"; do
  case $arg in
    --instance=*) INSTANCE_NAME="${arg#*=}" ;;
    --zone=*)     ZONE="${arg#*=}" ;;
    --project=*)  PROJECT="${arg#*=}" ;;
    --create)     CREATE_VM=true ;;
    --port=*)     PORT="${arg#*=}" ;;
  esac
done

echo "ARGUS GCP Deploy | Instance: $INSTANCE_NAME | Zone: $ZONE | Port: $PORT"

if ! command -v gcloud &> /dev/null; then
  echo "ERROR: gcloud CLI not found. Install from https://cloud.google.com/sdk/docs/install"
  exit 1
fi

[ -n "$PROJECT" ] && gcloud config set project "$PROJECT" --quiet

if [ "$CREATE_VM" = true ]; then
  echo "[1/5] Creating VM..."
  gcloud compute instances create "$INSTANCE_NAME" --zone="$ZONE" --machine-type="$MACHINE_TYPE" \
    --image-family=debian-12 --image-project=debian-cloud --boot-disk-size=20GB \
    --tags=argus-bb,http-server --metadata=enable-oslogin=true --scopes=cloud-platform
  sleep 10
else
  echo "[1/5] Using existing VM: $INSTANCE_NAME"
fi

echo "[2/5] Opening firewall port $PORT..."
RULE="allow-argus-${PORT}"
gcloud compute firewall-rules describe "$RULE" --quiet 2>/dev/null || \
  gcloud compute firewall-rules create "$RULE" --allow="tcp:${PORT}" --target-tags=argus-bb

echo "[3/5] Installing Node.js + PM2 on VM..."
gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --command="
  sudo apt-get update -qq
  command -v node || (curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash - 2>/dev/null && sudo apt-get install -y nodejs -qq)
  command -v pm2 || sudo npm install -g pm2 --quiet
"

echo "[4/5] Uploading ARGUS..."
TMP="/tmp/argus-deploy.tar.gz"
tar -czf "$TMP" --exclude=".git" --exclude="node_modules" --exclude=".env" --exclude="output" --exclude="loot" -C "$(dirname "$REPO_ROOT")" "$(basename "$REPO_ROOT")"
gcloud compute scp "$TMP" "${INSTANCE_NAME}:/tmp/argus-deploy.tar.gz" --zone="$ZONE"
rm -f "$TMP"
gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --command="
  mkdir -p ~/argus && tar -xzf /tmp/argus-deploy.tar.gz -C ~/argus --strip-components=1 && rm /tmp/argus-deploy.tar.gz
  cd ~/argus/dashboard && npm install --quiet
  [ -f ~/argus/.env ] || cp ~/argus/.env.example ~/argus/.env
  echo "IMPORTANT: Set DISCORD_WEBHOOK in ~/argus/.env then run: pm2 restart argus-dashboard"
"

echo "[5/5] Starting with PM2..."
gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --command="
  cd ~/argus
  pm2 stop argus-dashboard 2>/dev/null || true
  pm2 start dashboard/server.js --name argus-dashboard --env-file .env --restart-delay=3000
  pm2 save
"

IP=$(gcloud compute instances describe "$INSTANCE_NAME" --zone="$ZONE" --format="get(networkInterfaces[0].accessConfigs[0].natIP)" 2>/dev/null || echo "unknown")
echo ""
echo "ARGUS deployed! Dashboard: http://${IP}:${PORT}"
echo "SSH in and edit ~/argus/.env to set your DISCORD_WEBHOOK"