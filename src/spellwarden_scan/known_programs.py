"""Programs that public skills start, and the tools an attack is made with: names that a function of a script does not hide in the
summary of what a skill can do (`capabilities.py`). Common words that scripts name their own functions after are left out."""
from __future__ import annotations

NAMES = frozenset(
    """
    7z PlistBuddy ROPgadget Rscript aa-status ab accelerate adb add-apt-repository afl-fuzz age-keygen agent-browser
    aircrack-ng aireplay-ng airmon-ng airodump-ng alembic aliyun amass analyzeHeadless android anew ansible ansible-playbook
    apify apk apktool apt apt-add-repository apt-get apt-key argocd aria2c arjun arp assetfinder ast-grep at atq auditctl
    ausearch autorunsc autossh aws axel az azd b2 bandit bash bastion bazel bc bcftools bedtools belt bibtex binwalk bitsadmin
    black blender blkls blockdev bloodhound-python bore bq brew buf bun bundle bunx busco busybox bypassuac cadaver capsh
    cargo celery certbot certipy certutil cewl chage chattr checkov checksec chisel chktex chromium chroot cksum clamscan
    clang class-dump claude clawdhub clawhub cloudflared cmake cmux code codeql codesign codex composer conda configure consul
    convert copilot corepack cosign crackmapexec createdb crontab cryptsetup csc cscript csrutil cu curl curlie cursor cygpath
    d2 dalfox dash databricks dbus-send dcfldd dd deepspeed defuddle deno dig diskutil dmesg dnf dns2tcp dnsx doas docker
    docker-compose doppler dot dotnet dpkg dpkg-reconfigure dropbear dropdb dscl dvc eas ecs-cli emerge eslint evil-winrm
    exiftool expect fail2ban-client fakenet fc-list fdisk feroxbuster ffmpeg ffprobe ffuf findmnt findstr firebase firecrawl
    firewall-cmd fish flashrom flock floss flutter flux fly foremost free frida frida-ps frida-trace ftp fuser fusermount g++
    gau gbrain gcc gcloud gdb gdb-multiarch gdbus gem gemini getcap getent getsystem gf gh git gitleaks glab go gobuster gofmt
    goimports golangci-lint google-chrome gost govulncheck gpg gpg2 gradle gradlew graphify grok grpcurl grype gs-netcat
    gsettings gsocket gsutil gtimeout gunzip gvm-cli gws gzip hashcat hdiutil hdparm helm heroku hf hg host http httpie https
    httpx huggingface-cli hydra iconv ideviceinstaller ifconfig impacket-GetNPUsers impacket-GetUserSPNs impacket-psexec
    impacket-secretsdump impacket-ticketer inkscape insmod interactsh-client iodine ios iostat ip ipconfig iperf3 iptables
    iptables-save irm istioctl iwr jadx java javac john journalctl jq js jupyter just k6 kallisto katana kextload keytool
    kiro-cli ksh kubectl kubescape kubeseal lark-cli latexmk launchctl ldapsearch ldd lftp lighthouse linkerd links llama-cli
    llama-server llvm-cov llvm-profdata lm_eval loginctl logrotate lsb_release lsblk lscpu lsmod lsof ltrace lynx magick mail
    mailx make man markitdown masscan mc mdfind mdls medusa megacmd mimikatz minikube minimap2 mise mitmproxy mixcr mkfifo
    mkfs.ext4 mkfs.xfs mknod mkswap mmdc mmls modprobe mongosh mosh mount mpirun msf6 msfconsole msfvenom mshta msiexec msmtp
    mutmut mutt mvn mvnw mypy mysql mysqldump naabu nano nano-pdf nc ncat ndk-build neo4j net netcat netexec netstat newman
    nft nginx ngrok nikto nltest nm nmap nmcli node nohup npm nproc npx nsenter nslookup nssm nuclei nvcc nvidia-smi nvm nx
    nxc objdump objection oleid olevba ollama one_gadget open openclaw opencode openspec openssl openvpn osascript otool
    pacman pacu pandoc parallel passwd pbcopy pbpaste pdfimages pdfinfo pdflatex pdftk pdftoppm pdftotext perl pfctl
    pg_basebackup pg_dump pg_restore pgrep php phpggc phpunit ping pip pip-audit pip2 pip3 pipx pkexec pkill playwright
    playwright-cli plutil pm2 pnpm pnpx podman poetry powershell powershell.exe pre-commit prettier promtool protoc prowler
    proxy proxychains proxychains4 ps pspy64 psql ptrace pup pwsh py py-spy pypykatz pytest python python2 python3 python3.11
    qemu-system-x86_64 qlmanage qpdf qsreplace r2 rabbitmqctl railway ray rcat rclone rdesktop readelf reboot redis-cli reg
    regsvr32 rg route rpcclient rpm rsvg-convert rsync ruby ruff rundll32 runuser rustfilt rustup s3cmd s5cmd samtools sbatch
    scalpel schtasks scoop scp screen screencapture scutil searchsploit security semgrep sendmail sentry-cli service sestatus
    setenforce sftp sh shell shellcheck shodan shopify showmount shutdown skopeo smartctl smbclient smtp-user-enum snap snyk
    socat soffice sonar-scanner sops spctl sqlite3 sqlmap srun ss ssh ssh-add ssh-agent ssh-copy-id ssh-keygen ssh-keyscan
    sshd sshfs sshpass sshuttle staticcheck stdbuf steghide strace stripe su subfinder sudo supabase suricata svn sw_vers
    swaks swapon swift swiftc syft sync sysctl system_profiler systemctl systemd-analyze systemd-cat systemd-run systeminfo
    tailscale tar taskkill tasklist tccutil tcpdump tcpflow telegram-cli telnet tensorboard terraform terrascan tesseract
    tfsec tftp theHarvester tlmgr tmux top tor torchrun torify torsocks transfer trivy trufflehog tsc tsh tshark tsx twine
    udevadm ufw umount unshadow unshare unsquashfs unzip update-ca-certificates update-grub uptime upx useradd userdel usermod
    uuidgen uv uvicorn uvx vault velero vercel vi vim visudo vite vitest vllm vncviewer vol3 wafw00f wall watch waybackurls
    websocat wevtutil wfuzz wg wget wget2 whatweb whisper whois windsurf winget winpmem_mini_x64 winrm wmic wpscan wrangler
    wscat wscript wsl wslpath xattr xclip xcode-select xcodebuild xcrun xdg-open xdotool xelatex xfreerdp xmllint xsel xterm
    xurl yamllint yara yarn yq ysoserial yt-dlp yum zcat zeek zeek-cut zip zsh zsteg zypper """.split()
)
