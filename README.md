# Cheap-WIFI-indoor-Webcam-EZVIZ-H1c

## some deepseek slop
(Die Überschrift "some deepseek slop" wertet die Arbeit ab. Ein sachlicher Hinweis wie "Documentation drafted with DeepSeek, tested on real hardware" wäre hilfreicher, sofern er zutrifft) 😁😂

# EZVIZ CS-H1c local provisioning
# Cheap WiFi Indoor Webcam: EZVIZ H1c

Local setup and configuration of the **EZVIZ CS-H1c** indoor camera from the Linux command line. No vendor SDK is needed: both tools speak the camera's native protocol and link only against libc and OpenSSL.

![Platform](https://img.shields.io/badge/platform-Linux-blue)
![Language](https://img.shields.io/badge/language-C11-lightgrey)
![License](https://img.shields.io/badge/license-WTFPL-brightgreen)

## Features

- Join the camera to your WiFi and assign a static IP
- Configure video streams, microphone and speaker volume, OSD and logo
- Set time zone and NTP server
- Enable RTSP for use with ffmpeg or any NVR
- Play a beep or siren, and use audio through the RTSP backchannel
- Read back the complete configuration (read-only audit)

| Tool | Purpose |
|------|---------|
| `config-ezviz-cshic` | Provision and configure the camera |
| `read-ezviz-cshic` | Read and print the configuration, without changing it |

Version 1.26.

## Contents

- [Requirements](#requirements)
- [Build](#build)
- [Setup](#setup)
- [Configuration](#configuration)
- [Video and audio](#video-and-audio)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Security](#security)

## Requirements

- Linux with `gcc` and **OpenSSL 3.2 or newer** (Ubuntu 24.04 ships 3.0, which does not compile these tools)
- `nmcli` (NetworkManager) for the initial setup, `ffmpeg` for stream tests (optional)
- A 2.4 GHz WiFi network
- The **verification code** printed on the camera label

```bash
# Fedora
sudo dnf install gcc openssl-devel

# Ubuntu (26.04 or newer)
sudo apt install build-essential libssl-dev
```

## Build

```bash
git clone https://github.com/OttoMeister/Cheap-WIFI-indoor-Webcam-EZVIZ-H1c.git
cd Cheap-WIFI-indoor-Webcam-EZVIZ-H1c

gcc -O2 -Wall -Wextra -std=c11 -o config-ezviz-cshic config-ezviz-cshic.c -lssl -lcrypto
gcc -O2 -Wall -Wextra -std=c11 -o read-ezviz-cshic read-ezviz-cshic.c -lssl -lcrypto

./config-ezviz-cshic --version
./read-ezviz-cshic --version
```

## Setup

### 0. Set your variables

```bash
export EZCODE='<verification-code>'          # from the camera label
export AP_SSID='EZVIZ_<serial>'              # access point of the camera
export TARGET_SSID='<your-2.4GHz-ssid>'
export WPAPSK='<your-wifi-password>'
export CAM_MAC='<camera-mac>'
export CAM_IP='192.168.10.110'
export CAM_GATEWAY='192.168.10.1'
export CAM_DNS='192.168.10.254'
export CAM_NTP='192.168.10.1'
export CAM_TZ='UTC-05:00'
export WIFI_IF='<wifi-interface>'            # e.g. wlp99s0
```

### 1. Reset and connect to the camera

Hold the reset button for 4-5 seconds and wait 1-2 minutes until the access point appears.

```bash
nmcli d wifi | grep EZVIZ

sudo nmcli connection add type wifi con-name ezviz-ap ifname "$WIFI_IF" \
  ssid "$AP_SSID" wifi-sec.key-mgmt wpa-psk wifi-sec.psk "EZVIZ_$EZCODE"
sudo nmcli connection modify ezviz-ap \
  ipv4.never-default yes ipv4.ignore-auto-dns yes ipv6.method ignore
sudo nmcli connection up ezviz-ap

ping -c 3 192.168.8.1
```

### 2. Join your WiFi (DHCP)

The camera does not keep a static IP that is set while in access point mode. It therefore joins with DHCP first.

```bash
./config-ezviz-cshic --wifi-only --wifi-dhcp \
  --oldssid "$AP_SSID" --newssid "$TARGET_SSID" --newwpapsk "$WPAPSK" \
  --vericode "$EZCODE" --port 8000 --https 0
```

Reconnect your computer to your network and find the camera:

```bash
ip neigh | grep -i "$CAM_MAC"
export CAM_DHCP_IP='<address-found>'
```

### 3. Set the static IP

```bash
./config-ezviz-cshic \
  --oldssid "$TARGET_SSID" --newssid "$TARGET_SSID" --preserve-psk \
  --fixip "$CAM_IP" --netmask 255.255.255.0 --gateway "$CAM_GATEWAY" \
  --dns1 "$CAM_DNS" --dns2 "$CAM_DNS" \
  --ntpserver "$CAM_NTP" --timezone "$CAM_TZ" \
  --vericode "$EZCODE" --ip "$CAM_DHCP_IP" --port 8443 --https 1

ping -c 3 "$CAM_IP"
sudo nmcli connection delete ezviz-ap
```

## Configuration

All following commands use the same connection options:

```bash
CONN=(--ip "$CAM_IP" --port 8443 --https 1 --vericode "$EZCODE")
```

**Video streams**

```bash
./config-ezviz-cshic --stream \
  --main-encoding h264 --main-resolution 1920x1080 --main-fps 15 \
  --main-bitrate-control vbr --main-max-bitrate 1024 \
  --main-iframe 75 --main-quality best \
  --sub-encoding h264 --sub-resolution 704x480 --sub-fps 10 \
  --sub-bitrate-control vbr --sub-max-bitrate 512 \
  --sub-iframe 40 --sub-quality best \
  "${CONN[@]}"
```

**Date, time and label**

```bash
./config-ezviz-cshic --osd-time 1 --osd-date-format DD/MM/YYYY --osd-y 16 \
  --osd-weekday 0 --dst 0 --osd-text 'cam 110' "${CONN[@]}"
```

**Audio, logo and RTSP**

```bash
./config-ezviz-cshic --mic-volume 100 "${CONN[@]}"
./config-ezviz-cshic --speaker-volume 80 "${CONN[@]}"
./config-ezviz-cshic --logo 0 "${CONN[@]}"
./config-ezviz-cshic --rtsp 1 "${CONN[@]}"
```

**Siren test**

```bash
./config-ezviz-cshic --audio-alarm-mode siren --audio-alarm-times 2 "${CONN[@]}"
```

**Read back the settings**

```bash
./read-ezviz-cshic "${CONN[@]}"
```

Run `./config-ezviz-cshic --help` for all options. Add `--dry-run` to validate without writing.

## Video and audio

| Stream | URL | Maximum |
|--------|-----|---------|
| Main | `rtsp://admin:<code>@<ip>:554/Streaming/Channels/101` | 1920x1080, 15 fps, 1024 kbps |
| Sub | `rtsp://admin:<code>@<ip>:554/Streaming/Channels/102` | 704x480, 22 fps, 768 kbps |

**Snapshot**

```bash
ffmpeg -hide_banner -loglevel error -nostdin -rtsp_transport tcp \
  -i "rtsp://admin:${EZCODE}@${CAM_IP}:554/Streaming/Channels/101" \
  -map 0:v:0 -frames:v 1 -q:v 2 -y frame.jpg
```

**10 seconds of video with audio (sub stream)**

```bash
ffmpeg -hide_banner -loglevel error -nostdin -rtsp_transport tcp \
  -use_wallclock_as_timestamps 1 -fflags +genpts \
  -i "rtsp://admin:${EZCODE}@${CAM_IP}:554/Streaming/Channels/102" \
  -map 0:v:0 -map 0:a:0 -t 10 -c:v copy -c:a aac -b:a 64k \
  -movflags +faststart -y sub_10s_audio.mp4
```

## Limitations

- H.264 only, no H.265
- 2.4 GHz WiFi only
- OSD font size is fixed by the firmware
- Persistent alarm sound modes can only be set through the EZVIZ cloud
- Developed for the CS-H1c; other models are untested

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `SSL_OP_NO_..._CERTIFICATE_COMPRESSION` undeclared | OpenSSL is older than 3.2 |
| Access point disappears after step 2 | Expected, the camera has joined your WiFi |
| Camera does not show up on the network | Power-cycle it, or add `--with-reboot` in step 2 |
| RTSP connection refused | Run `--rtsp 1` (needed after a factory reset) |

## Security

- Do not commit your verification code or WiFi password.
- Consider blocking the camera's internet access in your firewall if you want local operation only.

## License

Released under the [WTFPL](http://www.wtfpl.net/).

## License

This project's original source code and documentation are released under the
WTFPL LICENSE. See [LICENSE](LICENSE).

<a href="http://www.wtfpl.net/"><img src="http://www.wtfpl.net/wp-content/uploads/2012/12/wtfpl-badge-4.png" width="80" height="15" alt="WTFPL" /></a>
