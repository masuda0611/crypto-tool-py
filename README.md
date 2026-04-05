# Crypto Tool (Python版)

ファイルをAES-256-CBCで暗号化・復号化する CLI ツールです。

## 必要要件

- Python 3.8+
- cryptography

インストール:

```bash
pip install cryptography
```

## 使い方

```bash
cd /Users/yusuke/Desktop/code/crypto-tool-py
python3 crypto_tool.py <input-file> [options]
```

### 例

ファイルを暗号化:

```bash
python3 crypto_tool.py secret.txt -p mypassword
# 出力: secret.txt.enc
```

ファイルを復号化:

```bash
python3 crypto_tool.py secret.txt.enc --decrypt -p mypassword
# 出力: secret.txt
```

パスワードファイルを指定:

```bash
echo "mypassword" > password.txt
python3 crypto_tool.py secret.txt --password-file password.txt
```

出力ファイルを指定:

```bash
python3 crypto_tool.py secret.txt -o encrypted.dat -p mypassword
```

### オプション

- `-o, --output FILE` : 出力ファイルパス
- `-p, --password PASS` : パスワード
- `--decrypt` : 復号化モード
- `--password-file FILE` : パスワードファイル

## セキュリティ仕様

- **暗号化アルゴリズム**: AES-256-CBC
- **鍵導出**: PBKDF2-SHA256 (100,000 iterations)
- **ソルト**: 16バイト (ランダム生成)
- **IV**: 16バイト (ランダム生成)
- **パディング**: PKCS7

## 注意

- パスワードは忘れないようにしてください（復元できません）
- 同じパスワードでも異なるソルトにより異なる暗号文が生成されます
- 暗号化ファイルは `.enc` 拡張子が付与されます