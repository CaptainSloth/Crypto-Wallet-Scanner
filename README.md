# Crypto Wallet Scanner

A web app that scans a drive or directory for old cryptocurrency wallets, checks their balances, and lets you sweep funds to a new address — all from a browser UI.

## Supported Wallets

| Wallet Software | File | Coins |
|---|---|---|
| Bitcoin Core | `wallet.dat` | BTC |
| Litecoin Core | `wallet.dat` | LTC |
| Dogecoin Core | `wallet.dat` | DOGE |
| MultiBit | `*.wallet` | BTC |
| MultiDoge | `*.wallet` | DOGE |
| MultiDoge key backup | `*.key` | DOGE |

Handles both encrypted and unencrypted wallets. For encrypted wallets, enter the passphrase in the UI to unlock.

## Install

```bash
pip install flask requests ecdsa cryptography pycryptodome
```

## Run

```bash
python app.py
```

Then open **http://localhost:5050** in your browser.

## Usage

1. Enter a drive or directory path (e.g. `/media/user/BackupDrive`) and click **Scan**
2. The app walks the directory tree and finds all wallet files
3. For **encrypted wallets** — enter the passphrase and click Unlock
4. Click **Check Balances** to query live balances for each wallet
5. Enter a destination address and click **Sweep** to broadcast a transaction sending all funds

## How it works

- **BDB wallets** (`wallet.dat`): scans raw BerkeleyDB binary for `key`/`ckey` records, extracts public keys and (optionally) decrypts private keys using `EVP_BytesToKey` + AES-256-CBC
- **bitcoinj wallets** (`*.wallet`): scans protobuf binary for 32-byte private key fields
- **Key backup files** (`*.key`): decrypts OpenSSL AES-256-CBC base64 files with legacy MD5 key derivation
- **Balances**: queried via blockchain.info (BTC), blockcypher (LTC/DOGE)
- **Sweep**: builds and signs a legacy P2PKH transaction locally, broadcasts via public API

## Dependencies

- [Flask](https://flask.palletsprojects.com/) — web server
- [ecdsa](https://github.com/tlsfuzzer/python-ecdsa) — transaction signing
- [cryptography](https://cryptography.io/) — EC key derivation
- [pycryptodome](https://pycryptodome.readthedocs.io/) — AES decryption
- [requests](https://requests.readthedocs.io/) — balance/broadcast API calls
