#!/usr/bin/env python3
"""
Crypto Wallet Scanner — finds wallets on a drive, checks balances, sweeps funds.
Supports: Bitcoin Core, Litecoin Core, Dogecoin Core, MultiBit, MultiDoge, .key backups
"""
import os, re, hashlib, struct, subprocess, uuid, threading, time
import requests
from flask import Flask, request, jsonify, render_template
from cryptography.hazmat.primitives.asymmetric.ec import derive_private_key, SECP256K1
from cryptography.hazmat.backends import default_backend
from ecdsa import SigningKey, SECP256k1
from ecdsa.util import sigencode_der_canonize

app = Flask(__name__)

# In-memory state (wallet_id → wallet dict)
wallets = {}
scan_status = {"running": False, "found": 0, "scanned": 0, "path": ""}

# ── Crypto primitives ────────────────────────────────────────────────────────

BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

def sha256d(d): return hashlib.sha256(hashlib.sha256(d).digest()).digest()
def rmd160(d): return subprocess.run(['openssl','dgst','-ripemd160','-binary'],input=d,capture_output=True).stdout
def hash160(d): return rmd160(hashlib.sha256(d).digest())

def b58decode(s):
    n = 0
    for c in s: n = n * 58 + BASE58.index(c)
    pad = len(s) - len(s.lstrip('1'))
    return b'\x00' * pad + n.to_bytes(max((n.bit_length()+7)//8, 1), 'big')

def b58encode(data):
    n = int.from_bytes(data, 'big'); r = ''
    while n > 0: n, rem = divmod(n, 58); r = BASE58[rem] + r
    pad = len(data) - len(data.lstrip(b'\x00'))
    return '1' * pad + r

def privkey_to_pubkey(privbytes, compressed=True):
    ki = int.from_bytes(privbytes, 'big')
    priv = derive_private_key(ki, SECP256K1(), default_backend())
    pub = priv.public_key().public_numbers()
    x = pub.x.to_bytes(32, 'big')
    if compressed:
        return (b'\x02' if pub.y % 2 == 0 else b'\x03') + x
    return b'\x04' + x + pub.y.to_bytes(32, 'big')

def pubkey_to_addr(pubkey, version_byte):
    h160 = hash160(pubkey)
    payload = bytes([version_byte]) + h160
    return b58encode(payload + sha256d(payload)[:4])

def privkey_to_wif(privbytes, wif_version, compressed=True):
    raw = bytes([wif_version]) + privbytes + (b'\x01' if compressed else b'')
    return b58encode(raw + sha256d(raw)[:4])

def wif_to_privkey(wif):
    raw = b58decode(wif)
    privkey = raw[1:33]
    compressed = len(raw) == 38
    return privkey, compressed

# ── Coin config ──────────────────────────────────────────────────────────────

COINS = {
    'BTC':  {'addr_ver': 0x00, 'wif_ver': 0x80, 'name': 'Bitcoin'},
    'LTC':  {'addr_ver': 0x30, 'wif_ver': 0xb0, 'name': 'Litecoin'},
    'DOGE': {'addr_ver': 0x1e, 'wif_ver': 0x9e, 'name': 'Dogecoin'},
}

def detect_coin_from_path(path):
    p = path.lower()
    if 'litecoin' in p: return 'LTC'
    if 'dogecoin' in p or 'multidoge' in p or 'doge' in p: return 'DOGE'
    if 'bitcoin' in p or 'multibit' in p: return 'BTC'
    return 'BTC'

def detect_coin_from_content(data):
    if b'org.litecoin' in data: return 'LTC'
    if b'org.dogecoin' in data or b'dogecoin' in data.lower(): return 'DOGE'
    return 'BTC'

# ── Wallet file discovery ────────────────────────────────────────────────────

WALLET_PATTERNS = ['wallet.dat', '*.wallet', '*.key']

def find_wallets(root_path):
    found = []
    skip_dirs = {'windows', 'system32', 'program files', 'programdata', '__macosx',
                 'node_modules', '.git', 'emby', 'AppData\\Local\\Temp', 'appdata/local/temp'}
    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        # Skip irrelevant directories
        low = dirpath.lower()
        if any(s in low for s in skip_dirs):
            dirnames.clear()
            continue
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            if fname == 'wallet.dat':
                found.append(('core', fpath))
            elif fname.endswith('.wallet') and any(x in low for x in ['multibit','multidoge','bitcoin','litecoin','dogecoin','electrum']):
                found.append(('bitcoinj', fpath))
            elif fname.endswith('.key') and any(x in low for x in ['multibit','multidoge','doge','bitcoin']):
                found.append(('keyfile', fpath))
    return found

# ── BDB Core wallet parser ───────────────────────────────────────────────────

def evp_bytes_to_key(password, salt, count):
    d = b''; d_i = b''
    while len(d) < 48:
        h = hashlib.sha512(d_i + password + salt).digest()
        for _ in range(count - 1): h = hashlib.sha512(h).digest()
        d_i = h; d += d_i
    return d[:32], d[32:48]

def parse_core_wallet(data, coin):
    cfg = COINS[coin]
    keys = []

    # Check for mkey (encryption)
    encrypted = b'\x04mkey' in data

    if not encrypted:
        # Unencrypted: scan for \x03key records
        for m in re.finditer(b'\x03key', data):
            pos = m.end()
            if pos + 1 >= len(data): continue
            pub_len = data[pos]
            if pub_len not in (33, 65): continue
            pubkey = data[pos+1:pos+1+pub_len]
            pos2 = pos + 1 + pub_len
            if pos2 >= len(data): continue
            priv_len = data[pos2]
            if priv_len < 32: continue
            privkey = data[pos2+1:pos2+33]
            if len(set(privkey)) < 5: continue
            try:
                pubkey_comp = privkey_to_pubkey(privkey, compressed=True)
                addr = pubkey_to_addr(pubkey_comp, cfg['addr_ver'])
                wif = privkey_to_wif(privkey, cfg['wif_ver'])
                keys.append({'addr': addr, 'wif': wif, 'encrypted_key': None})
            except: pass
    else:
        # Encrypted: extract ckey records (public key is plaintext, privkey is encrypted)
        for m in re.finditer(b'\x04ckey(\x21(\x02|\x03).{32}|\x41\x04.{64})', data, re.DOTALL):
            payload = m.group(1)
            pubkey = payload[1:34] if payload[0:1] == b'\x21' else payload[1:66]
            compressed = len(pubkey) == 33
            end = m.end()
            vlen = data[end] if end < len(data) else 0
            enc_priv = data[end+1:end+1+vlen]
            try:
                addr = pubkey_to_addr(pubkey, cfg['addr_ver'])
                keys.append({'addr': addr, 'wif': None, 'encrypted_key': enc_priv.hex(),
                             'pubkey': pubkey.hex(), 'compressed': compressed})
            except: pass

    # Get mkey for decryption later
    mkey = None
    if encrypted:
        mkey = extract_mkey(data)

    return {'encrypted': encrypted, 'keys': keys, 'mkey': mkey}

def extract_mkey(data):
    mkey_key = b'\x04mkey\x01\x00\x00\x00'
    idx = data.find(mkey_key)
    if idx == -1: return None
    pos = idx + len(mkey_key)
    try:
        key_len = data[pos]; pos += 1
        if key_len != 48: return None
        enc_key = data[pos:pos+48]; pos += 48
        salt_len = data[pos]; pos += 1
        if salt_len != 8: return None
        salt = data[pos:pos+8]; pos += 8
        method = struct.unpack_from('<I', data, pos)[0]; pos += 4
        if method != 0: return None
        iters = struct.unpack_from('<I', data, pos)[0]
        return {'enc_key': enc_key, 'salt': salt, 'iters': iters}
    except: return None

def decrypt_master_key(mkey, passphrase):
    from Crypto.Cipher import AES
    key, iv = evp_bytes_to_key(passphrase.encode('utf-8'), mkey['salt'], mkey['iters'])
    dec = AES.new(key, AES.MODE_CBC, iv).decrypt(mkey['enc_key'])
    if dec[32:] != b'\x10' * 16: return None
    return dec[:32]

def decrypt_privkey(enc_hex, master_key, iv_hex=None):
    from Crypto.Cipher import AES
    enc = bytes.fromhex(enc_hex)
    if iv_hex:
        iv = bytes.fromhex(iv_hex)
    else:
        iv = b'\x00' * 16
    dec = AES.new(master_key, AES.MODE_CBC, iv).decrypt(enc[:32])
    return dec

# ── bitcoinj protobuf parser ─────────────────────────────────────────────────

def parse_bitcoinj_wallet(data, coin):
    cfg = COINS[coin]
    keys = []
    # Check for encryption marker
    encrypted = b'ENCRYPTED' in data or b'encrypted_data' in data

    for m in re.finditer(b'\x12\x20(.{32})', data, re.DOTALL):
        privkey = m.group(1)
        if len(set(privkey)) < 5: continue
        try:
            ki = int.from_bytes(privkey, 'big')
            if ki == 0: continue
            pubkey = privkey_to_pubkey(privkey, compressed=True)
            addr = pubkey_to_addr(pubkey, cfg['addr_ver'])
            wif = privkey_to_wif(privkey, cfg['wif_ver'])
            keys.append({'addr': addr, 'wif': wif, 'encrypted_key': None})
        except: pass

    return {'encrypted': encrypted and len(keys) == 0, 'keys': keys, 'mkey': None}

# ── OpenSSL .key file parser ─────────────────────────────────────────────────

def parse_key_file(data, coin):
    cfg = COINS[coin]
    text = data.decode('ascii', errors='ignore').strip()
    # Check if it's base64 OpenSSL encrypted
    if text.startswith('U2FsdGVkX1'):
        return {'encrypted': True, 'keys': [], 'raw_data': text, 'mkey': None}
    # Already decrypted WIF key(s)
    keys = []
    for line in text.splitlines():
        parts = line.strip().split()
        if parts and len(parts[0]) > 30:
            wif = parts[0]
            try:
                privkey, compressed = wif_to_privkey(wif)
                pubkey = privkey_to_pubkey(privkey, compressed)
                addr = pubkey_to_addr(pubkey, cfg['addr_ver'])
                keys.append({'addr': addr, 'wif': wif, 'encrypted_key': None})
            except: pass
    return {'encrypted': False, 'keys': keys, 'mkey': None}

def decrypt_key_file(raw_data, passphrase, coin):
    cfg = COINS[coin]
    keys = []
    for md in ['md5', 'sha256']:
        try:
            result = subprocess.run(
                ['openssl', 'enc', '-d', '-aes-256-cbc', '-a', f'-md', md, '-pass', f'pass:{passphrase}'],
                input=raw_data.encode(), capture_output=True, timeout=5
            )
            text = result.stdout.decode('ascii', errors='ignore').strip()
            for line in text.splitlines():
                parts = line.strip().split()
                if parts and len(parts[0]) > 30:
                    wif = parts[0]
                    try:
                        privkey, compressed = wif_to_privkey(wif)
                        pubkey = privkey_to_pubkey(privkey, compressed)
                        addr = pubkey_to_addr(pubkey, cfg['addr_ver'])
                        keys.append({'addr': addr, 'wif': wif})
                    except: pass
            if keys: break
        except: pass
    return keys

# ── Balance checking ─────────────────────────────────────────────────────────

def check_balances_btc(addrs):
    balances = {}
    for i in range(0, len(addrs), 50):
        batch = addrs[i:i+50]
        try:
            r = requests.get('https://blockchain.info/balance?active=' + '|'.join(batch), timeout=15)
            if r.status_code == 200:
                for addr, info in r.json().items():
                    if info['final_balance'] > 0:
                        balances[addr] = info['final_balance'] / 1e8
            time.sleep(0.3)
        except: pass
    return balances

def check_balances_ltc(addrs):
    balances = {}
    for addr in addrs:
        try:
            r = requests.get(f'https://api.blockcypher.com/v1/ltc/main/addrs/{addr}/balance', timeout=10)
            if r.status_code == 200:
                bal = r.json().get('balance', 0)
                if bal > 0: balances[addr] = bal / 1e8
            time.sleep(0.3)
        except: pass
    return balances

def check_balances_doge(addrs):
    balances = {}
    for i in range(0, len(addrs), 20):
        batch = addrs[i:i+20]
        try:
            r = requests.get(
                'https://api.blockcypher.com/v1/doge/main/addrs/' + ';'.join(batch) + '/balance',
                timeout=15)
            if r.status_code == 200:
                items = r.json() if isinstance(r.json(), list) else [r.json()]
                for item in items:
                    if item.get('balance', 0) > 0:
                        balances[item['address']] = item['balance'] / 1e8
            time.sleep(0.5)
        except: pass
    return balances

def check_balances(addrs, coin):
    if coin == 'BTC': return check_balances_btc(addrs)
    if coin == 'LTC': return check_balances_ltc(addrs)
    if coin == 'DOGE': return check_balances_doge(addrs)
    return {}

# ── Transaction builder / sweeper ────────────────────────────────────────────

def varint(n):
    if n < 0xfd: return bytes([n])
    elif n <= 0xffff: return b'\xfd' + struct.pack('<H', n)
    return b'\xfe' + struct.pack('<I', n)

def p2pkh_script(addr):
    raw = b58decode(addr)
    return b'\x76\xa9\x14' + raw[1:21] + b'\x88\xac'

def p2sh_script(addr):
    raw = b58decode(addr)
    return b'\xa9\x14' + raw[1:21] + b'\x87'

def get_utxos(addr, coin):
    if coin == 'BTC':
        r = requests.get(f'https://blockchain.info/unspent?active={addr}', timeout=15)
        if r.status_code != 200: return []
        return [{'txid': u['tx_hash_big_endian'], 'vout': u['tx_output_n'], 'value': u['value']}
                for u in r.json().get('unspent_outputs', [])]
    else:
        api = 'ltc' if coin == 'LTC' else 'doge'
        r = requests.get(f'https://api.blockcypher.com/v1/{api}/main/addrs/{addr}?unspentOnly=true', timeout=15)
        if r.status_code != 200: return []
        d = r.json()
        return [{'txid': u['tx_hash'], 'vout': u['tx_output_n'], 'value': u['value']}
                for u in d.get('txrefs', []) if not u.get('spent', True)]

def build_and_sign_tx(utxos, privkey_bytes, compressed, from_addr, to_addr, fee_sat):
    pubkey = privkey_to_pubkey(privkey_bytes, compressed)
    total_in = sum(u['value'] for u in utxos)
    send_sat = total_in - fee_sat
    n_in = len(utxos)

    # Determine output script type
    if to_addr.startswith('3') or to_addr.startswith('M'):
        script_out = p2sh_script(to_addr)
    else:
        script_out = p2pkh_script(to_addr)

    script_in = p2pkh_script(from_addr)

    def mk_tx(scriptsigs, add_hashtype=False):
        raw = struct.pack('<I', 1)
        raw += varint(n_in)
        for i, u in enumerate(utxos):
            raw += bytes.fromhex(u['txid'])[::-1]
            raw += struct.pack('<I', u['vout'])
            sc = scriptsigs[i]
            raw += varint(len(sc)) + sc
            raw += struct.pack('<I', 0xffffffff)
        raw += varint(1)
        raw += struct.pack('<Q', send_sat)
        raw += varint(len(script_out)) + script_out
        raw += struct.pack('<I', 0)
        if add_hashtype: raw += struct.pack('<I', 1)
        return raw

    sk = SigningKey.from_string(privkey_bytes, curve=SECP256k1)
    scriptsigs = []
    for i in range(n_in):
        scripts = [b'' for _ in utxos]
        scripts[i] = script_in
        preimage = mk_tx(scripts, add_hashtype=True)
        sighash = sha256d(preimage)
        der_sig = sk.sign_digest(sighash, sigencode=sigencode_der_canonize) + b'\x01'
        scriptsigs.append(bytes([len(der_sig)]) + der_sig + bytes([len(pubkey)]) + pubkey)

    return mk_tx(scriptsigs).hex(), send_sat

def broadcast_tx(raw_hex, coin):
    if coin == 'BTC':
        r = requests.post('https://blockchain.info/pushtx', data={'tx': raw_hex}, timeout=20)
        return r.status_code == 200, r.text.strip()
    else:
        api = 'ltc' if coin == 'LTC' else 'doge'
        r = requests.post(f'https://api.blockcypher.com/v1/{api}/main/txs/push',
                          json={'tx': raw_hex}, timeout=20)
        ok = r.status_code in (200, 201)
        txid = r.json().get('tx', {}).get('hash', '') if ok else r.text[:200]
        return ok, txid

def estimate_fee(n_inputs, coin):
    # Approx vbytes: input ~148B, output ~34B, overhead ~10B
    size = n_inputs * 148 + 34 + 10
    sat_per_byte = 20 if coin == 'BTC' else 2
    return size * sat_per_byte

# ── Flask routes ─────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def api_scan():
    global scan_status
    path = request.json.get('path', '').strip()
    if not os.path.isdir(path):
        return jsonify({'error': f'Directory not found: {path}'}), 400

    def do_scan():
        global scan_status
        scan_status = {'running': True, 'found': 0, 'scanned': 0, 'path': path}
        found_files = find_wallets(path)
        for wtype, wpath in found_files:
            scan_status['scanned'] += 1
            try:
                wid = str(uuid.uuid4())[:8]
                coin = detect_coin_from_path(wpath)
                with open(wpath, 'rb') as f: data = f.read()
                if len(data) == 0: continue
                # Refine coin detection from content
                if coin == 'BTC' and wtype == 'bitcoinj':
                    coin = detect_coin_from_content(data)

                if wtype == 'core':
                    parsed = parse_core_wallet(data, coin)
                elif wtype == 'bitcoinj':
                    parsed = parse_bitcoinj_wallet(data, coin)
                elif wtype == 'keyfile':
                    parsed = parse_key_file(data, coin)
                else:
                    continue

                if not parsed['keys'] and not parsed['encrypted']:
                    continue

                wallets[wid] = {
                    'id': wid, 'path': wpath, 'type': wtype, 'coin': coin,
                    'encrypted': parsed['encrypted'],
                    'keys': parsed['keys'],
                    'mkey': parsed.get('mkey'),
                    'raw_data': parsed.get('raw_data'),
                    'key_count': len(parsed['keys']),
                    'balances': {},
                    'status': 'found',
                }
                scan_status['found'] += 1
            except Exception as e:
                pass
        scan_status['running'] = False

    t = threading.Thread(target=do_scan, daemon=True)
    t.start()
    return jsonify({'ok': True})

@app.route('/api/scan/status')
def api_scan_status():
    result = dict(scan_status)
    result['wallets'] = [
        {k: v for k, v in w.items() if k not in ('keys', 'mkey', 'raw_data')}
        for w in wallets.values()
    ]
    return jsonify(result)

@app.route('/api/wallet/<wid>/unlock', methods=['POST'])
def api_unlock(wid):
    if wid not in wallets: return jsonify({'error': 'Not found'}), 404
    w = wallets[wid]
    passphrase = request.json.get('passphrase', '')

    if w['type'] == 'keyfile':
        keys = decrypt_key_file(w['raw_data'], passphrase, w['coin'])
        if not keys: return jsonify({'error': 'Wrong passphrase or decrypt failed'}), 400
        w['keys'] = keys
        w['encrypted'] = False
        w['key_count'] = len(keys)
        return jsonify({'ok': True, 'keys': len(keys)})

    if w['type'] == 'core' and w['mkey']:
        try:
            master_key = decrypt_master_key(w['mkey'], passphrase)
        except Exception as e:
            return jsonify({'error': f'Decrypt error: {e}'}), 400
        if not master_key: return jsonify({'error': 'Wrong passphrase'}), 400
        # Decrypt all keys
        cfg = COINS[w['coin']]
        unlocked = []
        for k in w['keys']:
            if k.get('encrypted_key'):
                try:
                    enc = bytes.fromhex(k['encrypted_key'])
                    privkey = decrypt_privkey(k['encrypted_key'], master_key)
                    pubkey = privkey_to_pubkey(privkey, k.get('compressed', True))
                    addr = pubkey_to_addr(pubkey, cfg['addr_ver'])
                    wif = privkey_to_wif(privkey, cfg['wif_ver'], k.get('compressed', True))
                    unlocked.append({'addr': addr, 'wif': wif, 'encrypted_key': None})
                except: pass
        w['keys'] = unlocked
        w['encrypted'] = False
        w['key_count'] = len(unlocked)
        return jsonify({'ok': True, 'keys': len(unlocked)})

    return jsonify({'error': 'Wallet type not supported for unlock'}), 400

@app.route('/api/wallet/<wid>/balances', methods=['POST'])
def api_balances(wid):
    if wid not in wallets: return jsonify({'error': 'Not found'}), 404
    w = wallets[wid]
    if w['encrypted']: return jsonify({'error': 'Wallet is locked'}), 400

    addrs = [k['addr'] for k in w['keys'] if k.get('addr')]
    if not addrs: return jsonify({'balances': {}})

    balances = check_balances(addrs, w['coin'])
    w['balances'] = balances
    return jsonify({'balances': balances, 'total': sum(balances.values())})

@app.route('/api/wallet/<wid>/sweep', methods=['POST'])
def api_sweep(wid):
    if wid not in wallets: return jsonify({'error': 'Not found'}), 404
    w = wallets[wid]
    if w['encrypted']: return jsonify({'error': 'Wallet is locked'}), 400

    to_addr = request.json.get('to_addr', '').strip()
    if not to_addr: return jsonify({'error': 'No destination address'}), 400

    results = []
    for k in w['keys']:
        addr = k.get('addr')
        wif = k.get('wif')
        if not addr or not wif: continue
        if addr not in w['balances'] or w['balances'][addr] == 0: continue

        try:
            privkey, compressed = wif_to_privkey(wif)
            utxos = get_utxos(addr, w['coin'])
            if not utxos: continue
            fee_sat = estimate_fee(len(utxos), w['coin'])
            total_in = sum(u['value'] for u in utxos)
            if total_in <= fee_sat: continue
            raw_hex, send_sat = build_and_sign_tx(utxos, privkey, compressed, addr, to_addr, fee_sat)
            ok, txid = broadcast_tx(raw_hex, w['coin'])
            results.append({
                'from': addr, 'amount': send_sat / 1e8, 'coin': w['coin'],
                'txid': txid if ok else None, 'error': None if ok else txid
            })
        except Exception as e:
            results.append({'from': addr, 'error': str(e)})

    return jsonify({'results': results})

@app.route('/api/wallets')
def api_wallets():
    return jsonify([
        {k: v for k, v in w.items() if k not in ('keys', 'mkey', 'raw_data')}
        for w in wallets.values()
    ])

@app.route('/api/wallets/clear', methods=['POST'])
def api_clear():
    wallets.clear()
    return jsonify({'ok': True})

if __name__ == '__main__':
    print("Wallet Scanner running at http://localhost:5050")
    app.run(host='0.0.0.0', port=5050, debug=False)
