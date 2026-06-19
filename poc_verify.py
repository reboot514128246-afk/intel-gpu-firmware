import struct
import os

def check_firmware(filepath):
    with open(filepath, 'rb') as f:
        data = f.read()

    findings = []

    # Check GuC/HuC/DMC Header (Generic 0x06 magic)
    if len(data) >= 16:
        magic, ver, res, size = struct.unpack_from('<IIII', data, 0)
        if magic == 0x06:
            # DWORD 4 is often a size or flag field.
            if size == 0x80000000:
                findings.append({
                    "type": "Inconsistent Header",
                    "detail": f"Large value (0x{size:08x}) in header size/flag field. Potential integer overflow or signedness issue in loader.",
                    "severity": "Medium"
                })

    return findings

firmware_dir = 'firmware'
results = []

for filename in os.listdir(firmware_dir):
    if filename.endswith('.bin'):
        path = os.path.join(firmware_dir, filename)
        findings = check_firmware(path)
        for f in findings:
            results.append((filename, f))

if results:
    print(f"{'Firmware':<30} | {'Type':<20} | {'Severity':<10} | {'Detail'}")
    print("-" * 100)
    for fw, res in results:
        print(f"{fw:<30} | {res['type']:<20} | {res['severity']:<10} | {res['detail']}")
else:
    print("No structural vulnerabilities detected in firmware manifests.")
