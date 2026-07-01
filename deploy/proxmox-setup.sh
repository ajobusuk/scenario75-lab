#!/bin/bash
# SCENARIO75 - Proxmox VM provisioning script
# Run this INSIDE a fresh Linux VM (Ubuntu 22.04 recommended) on your Proxmox host.
set -e

echo "[1/4] Updating system and installing Docker..."
sudo apt-get update -y
sudo apt-get install -y ca-certificates curl gnupg git

# Install Docker Engine + Compose plugin (official method)
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg
echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update -y
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin

echo "[2/4] Cloning lab repository..."
REPO_URL="${1:-https://github.com/YOUR_ORG/scenario75-lab.git}"
TARGET_DIR="/opt/scenario75-lab"
sudo git clone "$REPO_URL" "$TARGET_DIR" || echo "Repo already present, skipping clone"
cd "$TARGET_DIR"

echo "[3/4] Building and starting the lab (webapp on :3075, SSH on :2275)..."
sudo docker compose up -d --build

echo "[4/4] Verifying services..."
sleep 3
sudo docker compose ps

echo ""
echo "Deployment complete."
echo "  - Web app:      http://<VM_IP>:3075"
echo "  - Blue Team SSH: ssh analyst@<VM_IP> -p 2275   (password: blue_team_rocks)"
echo "  - Logs:         docker exec blue-team-ssh cat /opt/admin/logs/access.log"
