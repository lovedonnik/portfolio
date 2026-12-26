import hashlib

def read_file(path):
    try:    
        with open(path, "rb") as f:
            data = f.read    ()
    except FileNotFoundError:
        print('Такого файла не существует.')
        raise SystemExit
    except PermissionError:
        print('Нет доступа к файлу или указана директория вместо файла.')
        raise SystemExit
    except OSError as e:
        print('Возникла ошибка!', e)
        raise SystemExit
    return data

def calc_sha256(data):
    return hashlib.sha256(data).hexdigest()

def check_pe(data):
    if len(data) < 64 or data[0:2] != b'MZ':
        return None
    else:
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        pe_sig = data[pe_offset:pe_offset+4]
        if pe_sig == b'PE\x00\x00':
            machine = int.from_bytes(data[pe_offset+4:pe_offset+6], 'little')
            if machine == 0x014C: 
               return 'x86'
            elif machine == 0x8664: 
               return 'x64'
            else: 
                return hex(machine)
        else: return None

def scan_markers(data):
    current = []
    markers = [b"URLDownloadToFile", b"CryptUnprotectData", b"RegSetValueEx", b"VirtualAlloc", b"LoadLibrary", b"UPX", b"http://"]
    for kw in markers:
        if kw in data:
            current.append(kw.decode('ascii')) 
    return current 

def extract_ascii(data, min_len=4):
    found = []
    current = []
    for b in data:
        if 0x20 <= b <= 0x7E:
            current.append(b)
        else:
            if len(current)>=min_len:
                found.append(bytes(current).decode('ascii'))
            current = []
    if len(current)>=min_len:
        found.append(bytes(current).decode('ascii'))
    return found

def extract_utf16le(data, min_len=4):
    current = []
    found = []
    i=0
    while i+1<len(data):
        if 0x20<=data[i]<=0x7E and data[i+1] == 0x00:
            current.append(data[i])
            current.append(data[i+1])
            i+=2
        else:
            if len(current) >= min_len*2:
                found.append(bytes(current).decode("utf-16le"))
                current = []
            i=i+1
            current = []
    if len(current)>=min_len*2:
        found.append(bytes(current).decode("utf-16le"))
    return found      


def filter_ioc(strings):
    keywords = ['http', 'cmd', 'FLAG', '.exe', 'powershell', 'https', '.dll', 'HKLM', 'HKCU', 'Reg']
    result = []
    for s in strings:
        for kw in keywords:
            if kw in s:
                result.append(s)
                break
    return result

path = input("Введи путь до файла:").strip(' "')
data = read_file(path)
print("Размер файла: ", len(data))
print("SHA256:", calc_sha256(data))
arch = check_pe(data)
if arch is None:
    print('Это не PE.')
else: 
    print("Архитектура:", arch)
    print("Маркеры:", scan_markers(data))
    ascii_strs = extract_ascii(data, 6)
    utf16_strs = extract_utf16le(data, 6)
    print("ASCII (>=6):", len(ascii_strs), "| UTF-16LE (>=6):", len(utf16_strs))
    iocs = filter_ioc(ascii_strs + utf16_strs)
    print("Найдено IOC:", len(iocs))
    print(*iocs[:20], sep="\n")