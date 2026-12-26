data = bytes.fromhex("5f4343470d1818060f0219050507190607061903184247535643521844435650520519555e59")

for key in range(256):
    out = bytearray()
    for byte in data:
        out.append(byte ^ key)
    text = out.decode('ascii', errors='ignore')
    if 'http' in text:
        print('key:', hex(key))
        print('message:', text)