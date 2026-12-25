# Windows client setup — BitLocker Network Unlock, no domain

The client side of this project: how to make a Windows machine ask an NKPU server
(like an ESP32 running `nkpu_server`) for its BitLocker key at boot.

> **Origin and author.** The certificate template and the scripts in
> [`client/`](../client/) come from the [JNKPU-standalone](https://github.com/Al1c3-1337/JNKPU)
> fork of [JNKPU](https://github.com/iprice/JNKPU) by **Alice Haap** (fork version 1.2.0),
> which documents the no-domain recipe verified end-to-end against a Windows 11
> workstation. The scripts are translated from that fork's German originals; the
> registry keys, certutil invocations and policy values are unchanged. The
> original MS-NKPU protocol work and the errata credits go to **Iain Price**
> (original JNKPU) and **Edgar Olougouna** (Microsoft), who documented the
> protocol deviations the spec omits. The walkthrough below is adapted for
> pointing the client at an ESP32 server instead of a Linux one. Upstream's
> caveat, passed on: MS-NKPU may raise patent issues with commercial
> redistribution — read the Microsoft Open Specifications Promise yourself.

**Before you start: have the BitLocker recovery key somewhere offline.** From here
on you are editing `HKLM\SOFTWARE\Policies\Microsoft\FVE`. The fallback stays
TPM+PIN (or whatever policy you set): if the ESP32 is down, someone types a PIN.
Design accordingly.

## 1. Create the certificate

```
certreq.exe -new client\BitLocker-NetworkUnlock.inf BitLocker-NetworkUnlock.cer
```

Self-signed, 2048-bit RSA, Key Encipherment, EKU `1.3.6.1.4.1.311.67.1.1`
(BitLocker Network Unlock), 25 years, machine store. The `.inf` is the current
CNG variant from the Microsoft docs; if certreq complains, add `KeySpec=1` to
`[NewRequest]` — an old errata note.

## 2. Export the private key for the server

certreq put the keypair in `LocalMachine\My`, exportable:

```powershell
$c = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -like '*Network Unlock*'
Export-PfxCertificate -Cert $c -FilePath BitLocker-NetworkUnlock.pfx `
    -Password (Read-Host -AsSecureString 'PFX password')
```

From the PFX, produce what `nkpu_server`'s `/provision` takes — one RSA JWK with
`n`, `e` = 65537 and `d`, base64url:

```bash
openssl pkcs12 -in BitLocker-NetworkUnlock.pfx -nocerts -nodes -out key.pem
# n and d, base64url, from the PEM:
openssl rsa -in key.pem -noout -text   # check "Private-Key: (2048 bit)"
python3 - <<'EOF'
import base64, subprocess
out = subprocess.run(["openssl", "rsa", "-in", "key.pem", "-noout", "-text"],
                     capture_output=True, text=True).stdout
n = int(out.split("Modulus=")[1].split("\n")[0].replace(":", "").replace(" ", ""), 16)
d = int([l for l in out.splitlines() if l.strip().startswith("privateExponent")][0]
        .split(":")[1].strip().replace(" ", ""), 16)
b64 = lambda x: base64.urlsafe_b64encode(x.to_bytes((x.bit_length()+7)//8, "big")).decode()
print('{"n": "%s", "e": 65537, "d": "%s"}' % (b64(n), b64(d)))
EOF
# => the JSON body for: curl --json @- http://<esp-ip>/provision
```

This PFX is also your backup. Once the unlock works end to end, delete the
entry from `certlm.msc` → Personal — the machine that gets unlocked should not
itself hold the key that unlocks it. The `.cer` and the FVE_NKP copy keep the
public half; the private key belongs on the ESP32 and in the offline backup,
nowhere else.

## 3. Install certificate and policy

```
client\setup.cmd BitLocker-NetworkUnlock.cer
```

Two things happen, and they are the entire no-domain trick:

- `certutil -f -grouppolicy -addstore FVE_NKP` writes the certificate into the
  exact registry store bootmgr reads. It has to be certutil: the store is a
  serialized CryptoAPI store, not raw DER, so `reg add` can't build it.
- Seven `reg add` lines set the policy: `OSManageNKP=1` (the running Windows
  creates the protector itself), `UseAdvancedStartup=1`, and the five
  `UsePIN`/`UseTPM*` values to 2 = *allow* (0 = disallow, 1 = require). Set
  `UsePIN=1` instead if you want to *require* TPM+PIN as the fallback.

## 4. Reboot twice

`OSManageNKP=1` means the protector is created by a running Windows under
active policy: reboot 1 creates it, reboot 2 uses it.

## 5. Verify

```
client\verify.cmd
```

Or by hand: `manage-bde -protectors -get C:` must list **Network (Certificate
Based)** (type `TpmCertificate`, 9), and the entry name under
`HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\FVE_NKP\Certificates` must
equal the certificate's SHA-1 thumbprint.

## 6. Boot with the ESP32 up

The client sends its NKPU request as a DHCP broadcast on its network segment.
The ESP32 (`nkpu_server`, active and provisioned) must be on the same L2
broadcast domain — see the README and docs/design.md for the Wi-Fi caveats. A
DHCP server on the segment that answers BOOTP clients breaks the unlock (the
third client packet carries no message-type option); set it to DHCP-only.

## Traps, so you don't rediscover them

| Symptom | Cause |
|---|---|
| No protector after reboot | FVE_NKP store empty, or the policy didn't apply. You need **two** reboots: `OSManageNKP=1` means the running Windows creates the protector, so reboot 1 creates it and reboot 2 uses it. |
| Client broadcasts, server silent | Wrong certificate, or the ESP32 is not on the client's segment / its AP does not flood the broadcast. Check `ignored_count` and `on_rejected` in Home Assistant. |
| Another DHCP server answers | The third client packet carries no message-type option, so BOOTP-capable servers answer it and break the unlock. Set them to DHCP-only. |
| 48-digit recovery prompt | PCRs changed (firmware update, mainboard). Not automatable. |
| Key mismatch after provisioning | The certificate on the client must match the key on the ESP32; the server ignores the thumbprint the client sends (single key pair, as in JNKPU), so a mismatch shows up only as failed unlocks. |

**UEFI:** native mode, CSM **off**, network stack on, DHCP on the **first** NIC,
wired, TPM enabled. The network stack alone is the documented requirement — PXE
in the boot order is not needed, though some firmware only initialises the DHCP
driver when PXE is enabled. If PXE boot works, the UEFI DHCP driver works; that
isolates firmware from everything else.