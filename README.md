# Cheap-WIFI-indoor-Webcam-EZVIZ-H1c

## some deepseek slop

```bash
######## Cheap WIFI indoor Webcam EZVIZ H1c (CS-H1c-R101-1G2WR)
### Preparing
# Repository als Archiv laden und direkt entpacken
cd ~/tmp
wget -qO- https://github.com/ylemoigne/ezviz-enable-rtsp/archive/refs/heads/master.tar.gz | tar xz
mkdir -p ~/tmp/ezviz
cp -a ~/tmp/ezviz-enable-rtsp-main/lib ~/tmp/ezviz/
rm -rf ezviz-enable-rtsp-main/
# quell code lade
cp '/home/boss/Dokumente/deepseek-harness/default-workspace/ezviz/read-ezviz-cshic/read-ezviz-cshic.c' .
cp '/home/boss/Dokumente/deepseek-harness/default-workspace/ezviz/config-ezviz-cshic/config-ezviz-cshic.c' .
# compilieren
gcc -O2 -Wall -Wextra -std=c11 -o config-ezviz-cshic config-ezviz-cshic.c -ldl
gcc -O2 -Wall -Wextra -std=c11 -o read-ezviz-cshic read-ezviz-cshic.c -ldl
./read-ezviz-cshic --version && ./config-ezviz-cshic --version
# Defaulpasswort der Kamera
export EZCODE=XXXXXXX
# passwort des Wifi Kameranetzwerks 
export WPAPSK=XXXXXXXXXXXXXXX
# cam reset - Reset 4–5 s halten, 1–2 min warten, EZVIZ_BK1622803 muss erscheinen.
nmcli d wifi | grep EZVIZ
# 2C:CC:7A:2C:20:95 EZVIZ_BK1622803 Infra 3 65 Mbit/s 100 ▂▄▆█ WPA2 
# Verbinde Rechner mit Kamera
sudo nmcli connection add type wifi con-name ezviz-ap ifname wlp99s0 ssid 'EZVIZ_BK1622803' wifi-sec.key-mgmt wpa-psk wifi-sec.psk "EZVIZ_$EZCODE"
sudo nmcli connection up ezviz-ap
# test Verbindung
ping -vOc 3 192.168.8.1
## installing
# Füge die Kamera ins wifi netz ein mit statischer ip
./config-ezviz-cshic --oldssid 'EZVIZ_BK1622803' --newssid 'qwertzu_cam2.4'   --newwpapsk "$WPAPSK" --vericode "$EZCODE" --fixip 192.168.10.110 --netmask 255.255.255.0 --gateway 192.168.10.1 --dns1 192.168.10.254 --dns2 192.168.10.254 --ntpserver 192.168.10.1 --timezone 'UTC-05:00' --sdk-dir ./ezviz/lib --port 8443 --https 1
# leider geht die kamera mit DHCP ins qwertzu_cam2.4. suche die ip
ip neigh | grep -i '2c:cc:7a:2c:20:95'
192.168.10.3 dev enx0023563c8754 lladdr 2c:cc:7a:2c:20:95 STALE 
# Jetzt die fixe ip setzen
./config-ezviz-cshic --oldssid 'qwertzu_cam2.4' --newssid 'qwertzu_cam2.4'   --preserve-psk --vericode "$EZCODE" --fixip 192.168.10.110 --netmask 255.255.255.0 --gateway 192.168.10.1 --dns1 192.168.10.254 --dns2 192.168.10.254 --ntpserver 192.168.10.1 --timezone 'UTC-05:00' --ip 192.168.10.3 --port 8443 --https 1 --sdk-dir ./ezviz/lib
# So, jetzt sollte si auf .110 liegen
ping -vOc1 192.168.10.110
# lösche Verbindung zur kamera
nmcli connection delete ezviz-ap
ping -vOc 3 192.168.10.110
# test verbindung
./read-ezviz-cshic --vericode "$EZCODE" --port 8443 --https 1 --ip 192.168.10.110 --sdk-dir ./ezviz/lib 
#### Setting
# Einstellung Stream
./config-ezviz-cshic --stream --main-encoding h264 --main-resolution 1920x1080 --main-fps 15 --main-bitrate-control vbr --main-max-bitrate 1024 --main-iframe 75 --main-quality best --sub-encoding h264 --sub-resolution 704x480 --sub-fps 10 --sub-bitrate-control vbr --sub-max-bitrate 512 --sub-iframe 40 --sub-quality best --ip 192.168.10.110 --port 8443 --https 1 --vericode "${EZCODE}" --sdk-dir ./ezviz/lib
# Einstellung Audio
./config-ezviz-cshic --mic-volume 100 --ip 192.168.10.110 --port 8443 --https 1 --vericode "${EZCODE}" --sdk-dir ./ezviz/lib
# Einstellung Datum OSD
./config-ezviz-cshic --osd-time 1 --osd-x 0 --osd-y 16 --osd-font-size 0 --osd-align 5 --osd-date-format DD/MM/YYYY --osd-weekday 0 --osd-color white --dst 0 --test "cam 110" --ip 192.168.10.110 --port 8443 --https 1 --vericode "$EZCODE" --sdk-dir ./ezviz/lib
# RTSP-Dienst auf Port 554 einschalten
./config-ezviz-cshic --rtsp 1 --ip 192.168.10.110 --port 8443 --https 1 --vericode "$EZCODE" --sdk-dir ./ezviz/lib
# logo off
./config-ezviz-cshic --logo 0 --ip 192.168.10.110 --port 8443 --https 1 --vericode "$EZCODE" --sdk-dir ./ezviz/lib 
### USING
# mach ein bild:
ffmpeg -hide_banner -loglevel error -nostdin -rtsp_transport tcp -i "rtsp://admin:${EZCODE}@192.168.10.110:554/Streaming/Channels/101" -map 0:v:0 -frames:v 1 -q:v 2 -y frame.jpg
# erste tests mit audio (704x480)
ffmpeg -hide_banner -loglevel error -nostdin -rtsp_transport tcp -use_wallclock_as_timestamps 1 -fflags +genpts -i "rtsp://admin:${EZCODE}@192.168.10.110:554/Streaming/Channels/102" -map 0:v:0 -map 0:a:0 -t 10 -c:v copy -c:a aac -b:a 64k -movflags +faststart -y sub_10s_audio.mp4
# erste tests ohne audio (1920x1080)
ffmpeg -hide_banner -loglevel error -nostdin -rtsp_transport tcp -use_wallclock_as_timestamps 1 -fflags +genpts -i "rtsp://admin:${EZCODE}@192.168.10.110:554/Streaming/Channels/101" -map 0:v:0 -t 10 -an -c:v copy -movflags +faststart -y main_video.mp4
```
## License
This project is released under the WTFPL LICENSE.
<a href="http://www.wtfpl.net/"><img src="http://www.wtfpl.net/wp-content/uploads/2012/12/wtfpl-badge-4.png" width="80" height="15" alt="WTFPL" /></a>

