#!/usr/bin/env bash
# ARGUS — GCP VM Deployment Script
# Deploys the ARGUS dashboard to a Google Cloud VM instance
#
# Prerequisites:
#   1. gcloud CLI installed and authenticated: gcloud auth login
#   2. Project set: gcloud config set project YOUR_PROJECT_ID
#   3. VM instance already running (or use --create flag)
#
# Usage:
#   bash dashboard/deploy-gcp.sh --instance=argus-vm --zone=us-central1-a
#   bash dashboard/deploy-gcp.sh --instance=argus-vm --zone=us-central1-a --create

set -euo pipefail

# ── DEFAULTS (override via args or .env) ──────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

# Load .env if present
if [ -f "$REPO_ROOT/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  source "$REPO_ROOT/.env"
  set +a
fi

INSTANCE_NAME="${GCP_INSTANCE:-argus-vm}"
ZONE="${GCP_ZONE:-us-central1-a}"
PROJECT="${GCP_PROJECT:-}"
MACHINE_TYPE="${GCP_MACHINE_TYPE:-e2-medium}"
PORT="${PORT:-3000}"
CREATE_VM=false

# ── ARGUMENT PARSING ──────────────────────────────────────────────────────────
for arg in "$@"; do
  case $arg in
    --instance=*) INSTANCE_NAME="${arg#*=}" ;;
    --zone=*)     ZONE="${arg#*=}"          ;;
    --project=*)  PROJECT="${arg#*=}"       ;;
    --create)     CREATE_VM=true            ;;
    --port=*)     PORT="${arg#*=}"          ;;
    --help)
      echo "Usage: $0 [--instance=NAME] [--zone=ZONE] [--project=ID] [--create]"
      echo ""
      echo "Options:"
      echo "  --instance=NAME   VM instance name (default: argus-vm)"
      echo "  --zone=ZONE       GCP zone (default: us-central1-a)"
      echo "  --project=ID      GCP project ID"
      echo "  --port=PORT       Dashboard port (default: 3000)"
      echo "  --create          Create a new VM if it does not exist"
      exit 0
      ;;
  esac
done

echo ""
echo "  ARGUS — GCP Deployment"
echo "  ========================"
echo "  Instance: $INSTANCE_NAME"
echo "  Zone:     $ZONE"
echo "  Port:     $PORT"
echo ""

# ── CHECK GCLOUD ──────────────────────────────────────────────────────────────
if ! command -v gcloud &> /dev/null; then
  echo "ERROR: gcloud CLI not found."
  echo "Install from: https://cloud.google.com/sdk/docs/install"
  exit 1
fi

if [ -n "$PROJECT" ]; then
  gcloud config set project "$PROJECT" --quiet
fi

ACTIVE_PROJECT=$(gcloud config get-value project 2>/dev/null)
if [ -z "$ACTIVE_PROJECT" ]; then
  echo "ERROR: No GCP project set."
  echo "Run: gcloud config set project YOUR_PROJECT_ID"
  exit 1
fi
echo "Project: $ACTIVE_PROJECT"

# ── CREATE VM (optional) ──────────────────────────────────────────────────────
if [ "$CREATE_VM" = true ]; then
  echo ""
  echo "[1/5] Creating VM instance..."
  gcloud compute instances create "$INSTANCE_NAME" \
    --zone="$ZONE" \
    --machine-type="$MACHINE_TYPE" \
    --image-family=debian-12 \
    --image-project=debian-cloud \
    --boot-disk-size=20GB \
    --tags=argus-bb,http-server,https-server \
    --metadata=enable-oslogin=true \
    --scopes=cloud-platform
  echo "VM created ✓"
  sleep 10
else
  echo "[1/5] Using existing VM: $INSTANCE_NAME"
fi

# ── OPEN FIREWALL ─────────────────────────────────────────────────────────────
echo ""
echo "[2/5] Opening firewall port $PORT..."
RULE_NAME="allow-argus-${PORT}"
if ! gcloud compute firewall-rules describe "$RULE_NAME" --quiet 2>/dev/null; then
  gcloud compute firewall-rules create "$RULE_NAME" \
    --allow="tcp:${PORT}" \
    --target-tags=argus-bb \
    --description="Allow ARGUS dashboard on port $PORT"
  echo "Firewall rule created ✓"
else
  echo "Firewall rule already exists ✓"
fi

# ── INSTALL DEPENDENCIES ──────────────────────────────────────────────────────
echo ""
echo "[3/5] Installing Node.js, npm, PM2 on VM..."
gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --command="
  set -e
  echo 'Updating packages...'
  sudo apt-get update -qq

  if ! command -v node &> /dev/null; then
    echo 'Installing Node.js 20.x...'
    curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash - 2>/dev/null
    sudo apt-get install -y nodejs -qq
  fi

  if ! command -v pm2 &> /dev/null; then
    echo 'Installing PM2...'
    sudo npm install -g pm2 --quiet
  fi

  echo 'Node.js' \$(node --version) 'ready'
  echo 'PM2' \$(pm2 --version) 'ready'
"
echo "Dependencies installed ✓"

# ── UPLOAD ARGUS REPO ─────────────────────────────────────────────────────────
echo ""
echo "[4/5] Uploading ARGUS to VM..."

# Package the repo (excluding secrets and node_modules)
TMP_TAR="/tmp/argus-bb-deploy.tar.gz"
tar -czf "$TMP_TAR" \
  --exclude='.git' \
  --exclude='node_modules' \
  --exclude='.env' \
  --exclude='programs/*/reports/*' \
  --exclude='output' \
  --exclude='loot' \
  -C "$(dirname "$REPO_ROOT")" \
  "$(basename "$REPO_ROOT")"

gcloud compute scp "$TMP_TAR" "${INSTANCE_NAME}:/tmp/argus-bb-deploy.tar.gz" --zone="$ZONE"
rm -f "$TMP_TAR"

REPO_NAME=$(basename "$REPO_ROOT")
gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --command="
  set -e
  mkdir -p ~/argus
  tar -xzf /tmp/argus-bb-deploy.tar.gz -C ~/argus --strip-components=1
  rm /tmp/argus-bb-deploy.tar.gz

  cd ~/argus/dashboard
  npm install --quiet

  # Create .env if it doesn't exist
  if [ ! -f ~/argus/.env ]; then
    cp ~/argus/.env.example ~/argus/.env
    echo ''
    echo '========================================================='
    echo 'IMPORTANT: Edit ~/argus/.env on the VM and set:'
    echo '  DISCORD_WEBHOOK=https://discord.com/api/webhooks/...'
    echo '========================================================='
  fi

  echo 'Upload complete ✓'
"
echo "Upload complete ✓"

# ── START WITH PM2 ───────────────────────────────────────────────────────────
echo ""
echo "[5/5] Starting ARGUS with PM2..."
gcloud compute ssh "$INSTANCE_NAME" --zone="$ZONE" --command="
  set -e
  cd ~/argus

  # Stop existing process if any
  pm2 stop argus-dashboard 2>/dev/null || true
  pm2 delete argus-dashboard 2>/dev/null || true

  # Start dashboard
  pm2 start dashboard/server.js \
    --name argus-dashboard \
    --env-file .env \
    --log ~/.pm2/logs/argus.log \
    --error ~/.pm2/logs/argus-error.log \
    --restart-delay=3000 \
    --max-restarts=10

  # Save PM2 config and enable startup
  pm2 save
  sudo pm2 startup systemd -u \$USER --hp \$HOME 2>/dev/null || true

  echo 'PM2 started ✓'
  pm2 status
"

# ── GET EXTERNAL IP ───────────────────────────────────────────────────────────
EXTERNAL_IP=$(gcloud compute instances describe "$INSTANCE_NAME" \
  --zone="$ZONE" \
  --format="get(networkInterfaces[0].accessConfigs[0].natIP)" 2>/dev/null || echo "unknown")

echo ""
echo "======================================================"
echo "  ARGUS Dashboard deployed!"
echo "======================================================"
echo ""
echo "  URL: http://${EXTERNAL_IP}:${PORT}"
echo ""
echo "  NEXT STEPS:"
echo "  1. SSH into VM:  gcloud compute ssh $INSTANCE_NAME --zone=$ZONE"
echo "  2. Edit secrets: nano ~/argus/.env"
echo "     Set DISCORD_WEBHOOK=https://discord.com/api/webhooks/YOUR_WEBHOOK"
echo "  3. Restart:      pm2 restart argus-dashboard"
echo "  4. View logs:    pm2 logs argus-dashboard"
echo ""
echo "  MANAGEMENT:"
echo "  - Status:   pm2 status"
echo "  - Logs:     pm2 logs argus-dashboard"
echo "  - Restart:  pm2 restart argus-dashboard"
echo "  - Stop:     pm2 stop argus-dashboard"
echo ""
