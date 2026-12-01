#!/usr/bin/env bash
# Create the Phase 9 honeypot VM in VirtualBox (run from WSL; drives VBoxManage.exe on Windows).
#
# What it builds: "vardr-honeypot", Rocky Linux 9, 2 GB RAM, 2 vCPU, 20 GB dynamic disk,
# Pointer = USB tablet (absolute position: the mouse moves in/out freely; PS/2 needs capture).
# NIC 1 BRIDGED to the active Wi-Fi adapter (the VM becomes its own device on the LAN, so the
# ESP32 can reach it; NAT would hide it behind the laptop).
#
# Idempotent: if the VM already exists, it prints its info and exits without changing anything.
# Usage: infra/honeypot/create-vm.sh [path/to/rocky-minimal.iso]
set -euo pipefail

VM_NAME="vardr-honeypot"
VBOX="/mnt/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"
WIN_HOME="$(wslpath "$(cmd.exe /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r')")"
VM_DIR="${VM_DIR:-$WIN_HOME/VMs}"
ISO="${1:-$VM_DIR/iso/Rocky-9.9-x86_64-minimal.iso}"

[[ -x "$VBOX" ]] || { echo "VBoxManage.exe not found at $VBOX" >&2; exit 1; }

if "$VBOX" showvminfo "$VM_NAME" >/dev/null 2>&1; then
  echo "VM '$VM_NAME' already exists; not touching it."
  "$VBOX" showvminfo "$VM_NAME" --machinereadable | grep -E '^(VMState|memory|cpus|nic1|bridgeadapter1)='
  exit 0
fi

[[ -f "$ISO" ]] || { echo "ISO not found: $ISO" >&2; exit 1; }

# Bridge to the wireless adapter that is Up (by name, as VirtualBox reports it).
NIC="$("$VBOX" list bridgedifs | tr -d '\r' | awk '
  /^Name:/     { sub(/^Name:[ \t]+/, ""); name=$0 }
  /^Wireless:/ { wl=$2 }
  /^Status:/   { if (wl=="Yes" && $2=="Up") { print name; exit } }')"
[[ -n "$NIC" ]] || { echo "No wireless adapter that is Up; connect Wi-Fi first." >&2; exit 1; }
echo "Bridging to: $NIC"

win() { wslpath -w "$1"; }
DISK="$VM_DIR/$VM_NAME/$VM_NAME.vdi"

"$VBOX" createvm --name "$VM_NAME" --ostype RedHat_64 --basefolder "$(win "$VM_DIR")" --register
"$VBOX" modifyvm "$VM_NAME" \
  --memory 2048 --cpus 2 \
  --nic1 bridged --bridgeadapter1 "$NIC" \
  --graphicscontroller vmsvga --audio-enabled off \
  --usb-ohci on --mouse usbtablet \
  --boot1 dvd --boot2 disk --boot3 none --boot4 none
"$VBOX" createmedium disk --filename "$(win "$DISK")" --size 20480 --variant Standard
"$VBOX" storagectl "$VM_NAME" --name SATA --add sata --controller IntelAhci --portcount 2
"$VBOX" storageattach "$VM_NAME" --storagectl SATA --port 0 --device 0 --type hdd --medium "$(win "$DISK")"
"$VBOX" storageattach "$VM_NAME" --storagectl SATA --port 1 --device 0 --type dvddrive --medium "$(win "$ISO")"

echo "Created '$VM_NAME'. Start it from the VirtualBox window (or: VBoxManage.exe startvm $VM_NAME)."
