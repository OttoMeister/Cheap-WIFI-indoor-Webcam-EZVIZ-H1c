# Cheap-WIFI-indoor-Webcam-EZVIZ-H1c

## some deepseek slop
(Die Überschrift "some deepseek slop" wertet die Arbeit ab. Ein sachlicher Hinweis wie "Documentation drafted with DeepSeek, tested on real hardware" wäre hilfreicher, sofern er zutrifft) 😁😂

# EZVIZ CS-H1c local provisioning


```sh
## Preparing
cd ~/tmp 
cp /home/boss/Dokumente/deepseek-harness/default-workspace/ezviz/config-ezviz-cshic/config-ezviz-cshic.c . 
cp /home/boss/Dokumente/deepseek-harness/default-workspace/ezviz/read-ezviz-cshic/read-ezviz-cshic.c .
gcc -O2 -Wall -Wextra -std=c11 -o read-ezviz-cshic read-ezviz-cshic.c -lssl -lcrypto && ./read-ezviz-cshic --version #1.25
gcc -O2 -Wall -Wextra -std=c11 -o config-ezviz-cshic config-ezviz-cshic.c -lssl -lcrypto && ./config-ezviz-cshic --version #1.25
# Default settings
export EZCODE='OGBRGH'
export AP_SSID='EZVIZ_BK1622803'
export TARGET_SSID='qwertzu_cam2.4'
export WPAPSK='Solkn123Solkn123'
export CAM_MAC='2C:CC:7A:2C:20:95' 
export CAM_IP='192.168.10.110'
export CAM_GATEWAY='192.168.10.1'
export CAM_DNS='192.168.10.254'
export CAM_NTP='192.168.10.1'
export CAM_TZ='UTC-05:00'
export WIFI_IF='wlp99s0'
# cam reset - Reset 4–5 s halten, 1–2 min warten, EZVIZ_BK1622803 muss erscheinen.
nmcli d wifi | grep EZVIZ
# Verbinde Rechner mit Kamera
sudo nmcli connection delete ezviz-ap 2>/dev/null || true
sudo nmcli connection add type wifi con-name ezviz-ap ifname "$WIFI_IF" ssid "$AP_SSID" wifi-sec.key-mgmt wpa-psk wifi-sec.psk "EZVIZ_$EZCODE"
sudo nmcli connection modify ezviz-ap ipv4.never-default yes ipv4.ignore-auto-dns yes ipv6.method ignore
sudo nmcli connection up ezviz-ap
# test Verbindung
ping -vOc3 192.168.8.1
## installing
# Füge die Kamera ins wifi netz ein mit statischer ip
./config-ezviz-cshic --wifi-only --oldssid "$AP_SSID" --newssid "$TARGET_SSID" --newwpapsk "$WPAPSK" --vericode "$EZCODE" --fixip "$CAM_IP" --netmask 255.255.255.0 --gateway "$CAM_GATEWAY" --dns1 "$CAM_DNS" --dns2 "$CAM_DNS" --port 8000 --https 0
# leider geht die kamera mit DHCP ins qwertzu_cam2.4. suche die ip
ip neigh | grep -i $CAM_MAC
192.168.10.3 dev enx0023563c8754 lladdr 2c:cc:7a:2c:20:95 STALE
# Jetzt die fixe ip setzen
./config-ezviz-cshic --oldssid "$TARGET_SSID" --newssid "$TARGET_SSID" --preserve-psk --vericode "$EZCODE" --fixip "$CAM_IP" --netmask 255.255.255.0 --gateway "$CAM_GATEWAY" --dns1 "$CAM_DNS" --dns2 "$CAM_DNS" --ntpserver "$CAM_NTP" --timezone "$CAM_TZ" --ip 192.168.10.3 --port 8443 --https 1
# So, jetzt sollte sie auf "$CAM_IP" liegen
ping -vOc3 "$CAM_IP"
# lösche Verbindung zur kamera und schalte auf normales wifi
sudo nmcli connection delete ezviz-ap
# test verbindung
ping -vOc3 "$CAM_IP"
./read-ezviz-cshic --vericode "$EZCODE" --port 8443 --https 1 --ip "$CAM_IP"
#### All Setting
# Einstellung Stream
./config-ezviz-cshic --stream --main-encoding h264 --main-resolution 1920x1080 --main-fps 15 --main-bitrate-control vbr --main-max-bitrate 1024 --main-iframe 75 --main-quality best --sub-encoding h264 --sub-resolution 704x480 --sub-fps 10 --sub-bitrate-control vbr --sub-max-bitrate 512 --sub-iframe 40 --sub-quality best --ip "$CAM_IP" --port 8443 --https 1 --vericode "$EZCODE"
# Einstellung Datum OSD
./config-ezviz-cshic --osd-time 1 --osd-date-format DD/MM/YYYY --osd-y 16 --osd-weekday 0 --dst 0 --osd-text 'cam 110' --ip "$CAM_IP" --port 8443 --https 1 --vericode "$EZCODE"
# Einstellung Mic
./config-ezviz-cshic --mic-volume 100 --ip "$CAM_IP" --port 8443 --https 1 --vericode "$EZCODE"
# Einstellung Audio
./config-ezviz-cshic --speaker-volume 80 --ip "$CAM_IP" --port 8443 --https 1 --vericode "$EZCODE"
# logo off
./config-ezviz-cshic --logo 0 --ip "$CAM_IP" --port 8443 --https 1 --vericode "$EZCODE"
# RTSP-Dienst auf Port 554 einschalten
./config-ezviz-cshic --rtsp 1 --ip "$CAM_IP" --port 8443 --https 1 --vericode "$EZCODE"
# test alarm
./config-ezviz-cshic --audio-alarm-mode siren --audio-alarm-times 2 --ip "$CAM_IP" --port 8443 --https 1 --vericode "$EZCODE" 
### USING
# mach ein bild:
ffmpeg -hide_banner -loglevel error -nostdin -rtsp_transport tcp -i "rtsp://admin:${EZCODE}@192.168.10.110:554/Streaming/Channels/101" -map 0:v:0 -frames:v 1 -q:v 2 -y frame.jpg
# erste tests mit audio (704x480)
ffmpeg -hide_banner -loglevel error -nostdin -rtsp_transport tcp -use_wallclock_as_timestamps 1 -fflags +genpts -i "rtsp://admin:${EZCODE}@192.168.10.110:554/Streaming/Channels/102" -map 0:v:0 -map 0:a:0 -t 10 -c:v copy -c:a aac -b:a 64k -movflags +faststart -y sub_10s_audio.mp4
# erste tests ohne audio (1920x1080)
ffmpeg -hide_banner -loglevel error -nostdin -rtsp_transport tcp -use_wallclock_as_timestamps 1 -fflags +genpts -i "rtsp://admin:${EZCODE}@192.168.10.110:554/Streaming/Channels/101" -map 0:v:0 -t 10 -an -c:v copy -movflags +faststart -y main_video.mp4

```

## License

This project's original source code and documentation are released under the
WTFPL LICENSE. See [LICENSE](LICENSE).

<a href="http://www.wtfpl.net/"><img src="http://www.wtfpl.net/wp-content/uploads/2012/12/wtfpl-badge-4.png" width="80" height="15" alt="WTFPL" /></a>
