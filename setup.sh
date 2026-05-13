#!/bin/bash
set -e

RED='\033[0;31m'
NC='\033[0m' # No color (reset)

echo "Updating system..."
sudo apt update
sudo apt upgrade -y

echo "Installing dependencies..."
sudo apt install -y \
    git \
    autoconf \
    libtool \
    pkg-config \
    help2man \
    make \
    libqrencode-dev \
    libpcsclite-dev \
    libssl-dev
echo "Install daemon service"
sudo apt install pcscd -y
sudo systemctl restart pcscd

echo -e "${RED}Please reboot the system${NC}"
read -p "Press Enter to continue to finish the setup..."