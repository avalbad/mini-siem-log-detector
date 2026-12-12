# Lab setup: generating real logs

> **Only test systems you own or have written permission to test.** Run everything below
> inside your own isolated lab (for example two VMs on a host-only network). Never point
> these tools at systems on the internet or at anyone else's network.

## Topology

```
[ Kali VM ]  --- host-only network --->  [ Ubuntu Server VM "web01" ]
  attacker                                 sshd + nginx + ufw + minisiem
```

## 1. Prepare the Ubuntu server

```bash
sudo apt update && sudo apt install -y openssh-server nginx ufw
sudo ufw default deny incoming
sudo ufw allow 22/tcp && sudo ufw allow 80/tcp
sudo ufw logging on && sudo ufw enable
```

Log locations used by this project:

| Log | Path |
|---|---|
| SSH authentication | `/var/log/auth.log` |
| Web access | `/var/log/nginx/access.log` |
| Firewall | `/var/log/ufw.log` (or `/var/log/kern.log`) |

Create a throw-away test account with a weak password (lab only) so the brute force
can succeed: `sudo adduser labuser`.

## 2. Generate traffic from Kali (against your own VM only)

```bash
# Port scan
nmap -sS -p 1-1000 <UBUNTU_VM_IP>

# SSH password guessing with a small wordlist you wrote yourself
hydra -l labuser -P small-wordlist.txt ssh://<UBUNTU_VM_IP>

# Web probes against your own test site (e.g. DVWA)
curl "http://<UBUNTU_VM_IP>/?id=1'%20OR%20'1'='1"
gobuster dir -u http://<UBUNTU_VM_IP> -w small-dirs.txt
```

## 3. Run the detector

```bash
sudo python -m minisiem \
  --auth /var/log/auth.log \
  --web /var/log/nginx/access.log \
  --ufw /var/log/ufw.log \
  --out alerts.json --report report.md
```

Ubuntu 22.04+ writes ISO-8601 timestamps; older systems use classic syslog timestamps,
in which case pass `--year <year>` if the logs are not from the current year.

## 4. Telegram alerts (optional)

1. Create a bot with @BotFather and copy the token.
2. Send the bot a message, then read your chat id from
   `https://api.telegram.org/bot<TOKEN>/getUpdates`.
3. Export the credentials and enable the flag:

```bash
export TELEGRAM_BOT_TOKEN="123456:ABC..."
export TELEGRAM_CHAT_ID="123456789"
python -m minisiem --auth /var/log/auth.log --telegram --min-severity high
```

Never commit the token to Git. The project reads it from environment variables only.

## 5. Optional: view alerts in Wazuh / ELK

`alerts.json` can be shipped to Elasticsearch (Filebeat or `curl _bulk`) or read by a
Wazuh `localfile` entry. Map `mitre.technique_id` to the ATT&CK field of your platform
to get dashboards by tactic.
