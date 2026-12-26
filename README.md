# Cheap-WIFI-indoor-Webcam-EZVIZ-H1c

## some deepseek slop
(Die Überschrift "some deepseek slop" wertet die Arbeit ab. Ein sachlicher Hinweis wie "Documentation drafted with DeepSeek, tested on real hardware" wäre hilfreicher, sofern er zutrifft) 😁😁😁😁😁😁😁😁😁

# EZVIZ CS-H1c local provisioning

Local-only setup notes and C tools for the **EZVIZ CS-H1c** indoor camera
(`CS-H1c-R101-1G2WR`). The tools talk directly to the camera over Hikvision's
HCNetSDK; no EZVIZ account or cloud login is required for provisioning,
configuration, or RTSP.

> The camera has **no local web server**. Configuration is done through
> HCNetSDK on port 8443 (TLS) or 8000 (plain), and video/audio is read through
> RTSP on port 554.

## Tested environment

- EZVIZ CS-H1c, firmware `5.3.0.8` (build `0x00190713`)
- Linux x86_64
- `config-ezviz-cshic` 1.22, `read-ezviz-cshic` 1.0
- Hikvision HCNetSDK libraries (x86_64) from
  [ylemoigne/ezviz-enable-rtsp](https://github.com/ylemoigne/ezviz-enable-rtsp)

## What this repository contains

| File | Purpose |
|---|---|
| `config-ezviz-cshic.c` | Read/write the camera's network, stream, audio, OSD, RTSP, logo and diagnostic settings |
| `read-ezviz-cshic.c` | Read-only configuration audit |
| `Makefile` | Builds both tools |
| `SHA256SUMS` | SHA-256 checksums for the pinned HCNetSDK library bundle |
| `LICENSE` | WTFPL for this repository's own code and documentation |

The HCNetSDK libraries are not committed here. They are downloaded from the
repository linked above; see [Build](#build).

## Known limitations

- **Two-step IP setup is required.** In AP setup mode, the camera's WiFi setup
  service resets `NETCFG` back to `192.168.8.1`. A static IP written while the
  camera is in AP mode does not survive. Join the target WiFi with DHCP first,
  then set the static address from normal mode.
- **RTSP is off after a factory reset.** Run `--rtsp 1` after every reset.
- **No local web UI.** `isSupportWEB` is `0`; port 8443 is HCNetSDK/ISAPI over
  TLS, not HTTP.
- **Only 2.4 GHz WiFi.** The H1c does not support 5 GHz.
- **H.264 only.** Main stream supports up to 1920×1080 at 15 fps and 1024 kbps;
  sub stream supports up to 704×480 at 22 fps and 768 kbps. H.265 and 2560×1440
  are not available.
- **The main-stream audio path is unreliable.** Use the sub stream for audio
  detection and, if needed, a combined stream for recordings with sound.
- **OSD limitations.** Vertical position, date format, weekday and DST work.
  Horizontal position, font size, alignment and text color are ignored or
  reset by this firmware. The channel-name field is used for the `cam 110`
  label. The logo overlay is a separate setting.
- **Sound-alert modes are cloud-only.** Local attempts to control them through
  Hikvision's AudioAlarm/ISAPI APIs returned `SDK error 23`. The EZVIZ cloud
  API exposes the setting as `alarmSoundMode` (`0` short beep, `1` long
  beep/siren, `2` silent).
- **No RTSP backchannel.** The H1c's local two-way audio path is the Hikvision
  SDK voice channel, not RTSP.

## Requirements

- Linux host with `gcc`, `make`, `libdl`, `nmcli`, `ping` and `ffmpeg`
  (optional for RTSP checks)
- A working 2.4 GHz WiFi network
- The camera's **device verification code** (printed on the camera label; also
  the local admin password for HCNetSDK and RTSP)
- The camera AP password: `EZVIZ_<verification-code>`
- Optional: `nmap` for finding the DHCP address, `docker` for Frigate

`nmcli` commands need `sudo`. The C tools should be run as your normal user,
not with `sudo -E`; `sudo -E` drops the environment variables used below.

## Build

Clone this repository and download the HCNetSDK libraries:

```sh
git clone https://github.com/OttoMeister/Cheap-WIFI-indoor-Webcam-EZVIZ-H1c.git
cd Cheap-WIFI-indoor-Webcam-EZVIZ-H1c

# Pin the HCNetSDK bundle to a specific upstream commit.
SDK_COMMIT=15690d4a26639f90fa18ad9d8e6127eb8ba24d28
wget -qO- "https://github.com/ylemoigne/ezviz-enable-rtsp/archive/$SDK_COMMIT.tar.gz" | tar xz
rm -rf ezviz
mkdir -p ezviz
cp -a "ezviz-enable-rtsp-$SDK_COMMIT/lib" ezviz/
rm -rf "ezviz-enable-rtsp-$SDK_COMMIT"

# Verify the downloaded files were not altered in transit or upstream.
(cd ezviz && sha256sum --check --quiet ../SHA256SUMS)

make

./config-ezviz-cshic --version
./read-ezviz-cshic --version
```

`SHA256SUMS` contains the checksums for all 25 files in the pinned SDK `lib`
directory. The checksums prove integrity, not trust: compare them with the
libraries that were actually tested. The pinned commit above matches the
libraries used for the hardware tests documented here.

For this document, all commands are run from the repository root unless a
working directory is stated. The SDK directory is therefore `./ezviz/lib`.

## Variables

Set these once in your shell. Replace the placeholders.

```sh
export EZCODE='<camera-verification-code>'   # local device verification code
export AP_SSID='<camera-ap-ssid>'           # e.g. EZVIZ_<serial-suffix>
export TARGET_SSID='<2.4GHz-wifi-ssid>'
export WPAPSK='<2.4GHz-wifi-psk>'
export CAM_MAC='<camera-mac>'                # e.g. from the camera label
export CAM_IP='192.168.10.110'
export CAM_GATEWAY='192.168.10.1'
export CAM_DNS='192.168.10.254'
export CAM_NTP='192.168.10.1'
export CAM_TZ='UTC-05:00'
export WIFI_IF='<host-wifi-interface>'       # e.g. wlp99s0
export SDK_DIR='./ezviz/lib'
```

`EZCODE` is the device verification code, not the WiFi PSK and not an EZVIZ
account password. The camera AP password is `EZVIZ_$EZCODE`.

## 1. Reset and connect to the camera AP

Factory-reset the camera with the physical reset button (hold about 4–5
seconds while powered), then wait 1–2 minutes. The AP SSID should appear:

```sh
nmcli d wifi | grep EZVIZ
```

Connect the host to the camera AP:

```sh
sudo nmcli connection delete ezviz-ap 2>/dev/null || true
sudo nmcli connection add type wifi con-name ezviz-ap ifname "$WIFI_IF" \
  ssid "$AP_SSID" wifi-sec.key-mgmt wpa-psk wifi-sec.psk "EZVIZ_$EZCODE"
sudo nmcli connection modify ezviz-ap ipv4.never-default yes ipv4.ignore-auto-dns yes ipv6.method ignore
sudo nmcli connection up ezviz-ap

ping -c 3 192.168.8.1
```

The camera AP is at `192.168.8.1`. It has no internet; the host must use this
interface only for the camera AP.

## 2. Phase 1: join the target WiFi with DHCP

```sh
./config-ezviz-cshic --wifi-only --wifi-dhcp \
  --oldssid "$AP_SSID" \
  --newssid "$TARGET_SSID" \
  --newwpapsk "$WPAPSK" \
  --vericode "$EZCODE" \
  --with-reboot \
  --sdk-dir "$SDK_DIR" --port 8443 --https 1
```

Notes:

- `--wifi-only` writes only the WiFi configuration and skips NETCFG/NTP.
- `--wifi-dhcp` makes the initial join use DHCP.
- With v1.22, the `--fixip`, netmask, gateway and DNS options are optional
  for `--wifi-only --wifi-dhcp`; the camera joins DHCP. They are still required
  for static WiFi-only mode and for the normal network mode.
- `--with-reboot` is required with this tool version (the default is off).
- `NET_DVR_RebootDVR failed: SDK error 9` is normal here: the camera drops the
  AP connection before acknowledging the reboot.

The camera should now leave AP mode, reboot, and appear on the target WiFi.
The AP SSID disappears; this is expected.

## 3. Find the camera's DHCP address

Reconnect the host to the target network and discover the camera. Do not
assume it received `.3`; use the MAC address or a network scan:

```sh
ip neigh | grep -i "$CAM_MAC"
nmap -sn 192.168.10.0/24
```

Set the discovered address:

```sh
export CAM_DHCP_IP='<discovered-ip>'
```

The target network's DHCP server and gateway can be different from this
example; `192.168.10.0/24` is the network used in testing.

## 4. Phase 2: set the static address in normal mode

```sh
./config-ezviz-cshic \
  --oldssid "$TARGET_SSID" --newssid "$TARGET_SSID" \
  --preserve-psk \
  --vericode "$EZCODE" \
  --fixip "$CAM_IP" --netmask 255.255.255.0 \
  --gateway "$CAM_GATEWAY" --dns1 "$CAM_DNS" --dns2 "$CAM_DNS" \
  --ntpserver "$CAM_NTP" --timezone "$CAM_TZ" \
  --ip "$CAM_DHCP_IP" --port 8443 --https 1 \
  --with-reboot \
  --sdk-dir "$SDK_DIR"
```

This writes WiFi, `NETCFG`, and NTP while the camera is already on the target
network, so the static IP can persist. Wait for the reboot and verify:

```sh
ping -c 3 "$CAM_IP"
```

Then remove the temporary AP profile:

```sh
sudo nmcli connection delete ezviz-ap 2>/dev/null || true
```

A power-cycle test is recommended: disconnect the camera, reconnect it, and
confirm that `$CAM_IP` and the configured settings survive.

Read the full configuration back:

```sh
./read-ezviz-cshic --vericode "$EZCODE" --ip "$CAM_IP" \
  --port 8443 --https 1 --sdk-dir "$SDK_DIR"
```

## 5. Configure streams, audio and RTSP

The H1c supports H.264 only. The tested profile is:

```sh
./config-ezviz-cshic --stream \
  --main-encoding h264 --main-resolution 1920x1080 --main-fps 15 \
  --main-bitrate-control vbr --main-max-bitrate 1024 \
  --main-iframe 75 --main-quality best \
  --sub-encoding h264 --sub-resolution 704x480 --sub-fps 10 \
  --sub-bitrate-control vbr --sub-max-bitrate 512 \
  --sub-iframe 40 --sub-quality best \
  --ip "$CAM_IP" --port 8443 --https 1 \
  --vericode "$EZCODE" --sdk-dir "$SDK_DIR"
```

Microphone input volume:

```sh
./config-ezviz-cshic --mic-volume 100 \
  --ip "$CAM_IP" --port 8443 --https 1 \
  --vericode "$EZCODE" --sdk-dir "$SDK_DIR"
```

Speaker output volume:

```sh
./config-ezviz-cshic --speaker-volume 100 \
  --ip "$CAM_IP" --port 8443 --https 1 \
  --vericode "$EZCODE" --sdk-dir "$SDK_DIR"
```

Date/time OSD and channel label. Only the listed fields are effective on the
H1c; `--osd-x`, `--osd-font-size`, `--osd-align` and `--osd-color` are accepted
but ignored by this firmware:

```sh
./config-ezviz-cshic \
  --osd-time 1 --osd-y 16 \
  --osd-date-format DD/MM/YYYY \
  --osd-weekday 0 --dst 0 \
  --osd-label "cam 110" \
  --ip "$CAM_IP" --port 8443 --https 1 \
  --vericode "$EZCODE" --sdk-dir "$SDK_DIR"
```

The logo overlay is a separate mode and must not be combined with `--osd-*`:

```sh
./config-ezviz-cshic --logo 0 \
  --ip "$CAM_IP" --port 8443 --https 1 \
  --vericode "$EZCODE" --sdk-dir "$SDK_DIR"
```

Enable RTSP after every factory reset:

```sh
./config-ezviz-cshic --rtsp 1 \
  --ip "$CAM_IP" --port 8443 --https 1 \
  --vericode "$EZCODE" --sdk-dir "$SDK_DIR"
```

Verify:

```sh
./read-ezviz-cshic --vericode "$EZCODE" --ip "$CAM_IP" \
  --port 8443 --https 1 --sdk-dir "$SDK_DIR" | grep servicesSwitch
nmap -p 554 "$CAM_IP"
```

Expected: `"rtsp":1` and `554/tcp open`.

## RTSP URLs

```text
rtsp://admin:<verification-code>@192.168.10.110:554/Streaming/Channels/101
rtsp://admin:<verification-code>@192.168.10.110:554/Streaming/Channels/102
```

- `101` = main stream (1920×1080, record)
- `102` = sub stream (704×480/768×432 actual, detect/audio)

There is no `/stream1` or `/stream2` path on this model.

A quick snapshot test:

```sh
ffmpeg -hide_banner -loglevel error -nostdin -rtsp_transport tcp \
  -i "rtsp://admin:${EZCODE}@${CAM_IP}:554/Streaming/Channels/101" \
  -map 0:v:0 -frames:v 1 -q:v 2 -y frame.jpg
```

## Frigate

The camera uses direct RTSP URLs. Add this under `cameras:` in your Frigate
configuration:

```yaml
  camera_110:
    enabled: true
    ffmpeg:
      inputs:
        - path: rtsp://admin:{FRIGATE_RTSP_PASSWORD}@192.168.10.110:554/Streaming/Channels/102
          roles:
            - detect
            - audio
        - path: rtsp://admin:{FRIGATE_RTSP_PASSWORD}@192.168.10.110:554/Streaming/Channels/101
          roles:
            - record
    objects:
      track:
        - person
        - dog
        - cat
```

Set the password in the Frigate container environment:

```yaml
environment:
  FRIGATE_RTSP_PASSWORD: "${FRIGATE_RTSP_PASSWORD}"
```

`FRIGATE_RTSP_PASSWORD` is the camera verification code. Alternatively,
replace `{FRIGATE_RTSP_PASSWORD}` with the literal code (not recommended for a
public configuration).

Notes:

- Detect uses the sub stream; record uses the main stream.
- The camera's main-stream audio is unreliable. `audio` is assigned to the sub
  stream for detection; recordings may still have quiet or missing audio from
  the main stream.
- Frigate does not provide RTSP backchannel/two-way audio for this camera.
- The camera has no `/stream1` or `/stream2` paths.

Restart and check:

```sh
docker compose config
docker compose restart frigate
docker logs -f frigate
```

## Additional diagnostics

### ISAPI GET

```sh
./config-ezviz-cshic --isapi-get '/ISAPI/EZVIZ/IPC/System/servicesSwitch' \
  --ip "$CAM_IP" --port 8443 --https 1 \
  --vericode "$EZCODE" --sdk-dir "$SDK_DIR"
```

The H1c rejects many standard Hikvision ISAPI paths with `SDK error 23`. The
servicesSwitch endpoint is supported.

### Voice talk probe

The H1c supports two-way talk through the HCNetSDK voice channel. The
`--voice-probe` diagnostic opens voice channel 1, receives camera audio for five
seconds, and writes it to `/tmp/ezviz-voice.raw`.

Because the SDK loads `./libAudioRender.so` and `./libopenal.so.1` relative to
the current working directory, run it from the SDK directory:

```sh
cd ezviz/lib
LD_LIBRARY_PATH="$PWD:$PWD/HCNetSDKCom:${LD_LIBRARY_PATH:-}" \
  ../../config-ezviz-cshic --voice-probe \
  --ip "$CAM_IP" --port 8443 --https 1 \
  --vericode "$EZCODE" --sdk-dir .
```

Host playback is muted by default. The full-duplex session also sends host
microphone audio to the camera speaker, so feedback will occur if host playback
is enabled without headphones. Optional playback:

```sh
--voice-volume 65535
```

The RTSP path is playback-only; no RTSP backchannel has been observed.

### Audio alarm profile

The tool has generic Hikvision AudioAlarm profile commands:

```text
--audio-alarm-get
--audio-alarm-id
--audio-alarm-volume
--audio-alarm-times
--audio-alarm-test-id
```

On this H1c, the event AudioAlarm endpoints and event trigger endpoints return
`SDK error 23`. The three sound-alert modes (`silent`, `short beep`, `siren`)
are controlled through the EZVIZ cloud API field `alarmSoundMode` (`0` short
beep, `1` long beep/siren, `2` silent), not through a working local SDK
command.

## Troubleshooting

### `cannot read ./libhcnetsdk.so`

`--sdk-dir` is relative to the current working directory:

- From the repository root: `--sdk-dir ./ezviz/lib`
- From `ezviz/lib`: `--sdk-dir .`

### `Load libopenal.so.1 fail!` / `Load libAudioRender.so fail!`

Run the voice probe from `ezviz/lib` and set `LD_LIBRARY_PATH` as shown above.
These libraries are only needed for voice/audio playback.

### `NET_DVR_RebootDVR failed: SDK error 9`

Expected after a network write: the camera disconnects and reboots before the
acknowledgement is received. Wait for the camera to come back.

### RTSP `Connection refused`

RTSP is disabled after a factory reset. Run `--rtsp 1` and verify with
`read-ezviz-cshic` (`"rtsp":1`) and `nmap -p 554`.

### Camera AP disappears after phase 1

Expected. The camera left AP mode and joined the target WiFi. Reconnect the
host to the target network and find the DHCP address.

### OSD fields do not change

The H1c ignores horizontal position, font size, alignment and text color.
Vertical position, date format, weekday, DST and the channel-name field are
the useful controls.

### No web interface

The H1c firmware reports `isSupportWEB:0`. Use the C tools or RTSP.

## Security

- Never commit the camera verification code (`EZCODE`) or the WiFi PSK
  (`WPAPSK`) to a public repository. Use environment variables or placeholders.
- The camera's EZVIZ cloud access remains enabled and tries to reach
  `litedev.ezvizlife.com`; this cannot be disabled reliably through the local
  SDK. Use network isolation/firewall rules if you want to prevent outbound
  traffic.
- The camera AP has no internet access. Use the target network for normal
  operation.
- Frigate configuration should use `FRIGATE_RTSP_PASSWORD` rather than a
  literal device code.

## License

This project's original source code and documentation are released under the
WTFPL LICENSE. See [LICENSE](LICENSE).

<a href="http://www.wtfpl.net/"><img src="http://www.wtfpl.net/wp-content/uploads/2012/12/wtfpl-badge-4.png" width="80" height="15" alt="WTFPL" /></a>

The Hikvision HCNetSDK libraries downloaded from
[ylemoigne/ezviz-enable-rtsp](https://github.com/ylemoigne/ezviz-enable-rtsp)
are not part of this repository and remain subject to their own terms.

## Credits

- Hikvision HCNetSDK and the x86_64 library bundle from
  [ylemoigne/ezviz-enable-rtsp](https://github.com/ylemoigne/ezviz-enable-rtsp)
- Camera interaction and testing: OttoMeister
- Documentation drafted with assistance from DeepSeek and checked against the
  hardware test results documented here.
