#!/usr/bin/env python3
import argparse
import base64
import hashlib
import os
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def derive_key(password, salt, key_length=32):
    """PBKDF2を使ってパスワードから鍵を導出"""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=key_length,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(password.encode())


def encrypt_file(input_path, output_path, password):
    """ファイルをAES-256-CBCで暗号化"""
    salt = os.urandom(16)
    key = derive_key(password, salt)
    iv = os.urandom(16)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()

    with open(input_path, 'rb') as f:
        plaintext = f.read()

    # PKCS7パディング
    block_size = 16
    padding_length = block_size - (len(plaintext) % block_size)
    padding = bytes([padding_length] * padding_length)
    padded_plaintext = plaintext + padding

    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()

    # ヘッダー: salt + iv + ciphertext
    header = salt + iv + ciphertext

    with open(output_path, 'wb') as f:
        f.write(header)


def decrypt_file(input_path, output_path, password):
    """ファイルをAES-256-CBCで復号化"""
    with open(input_path, 'rb') as f:
        data = f.read()

    if len(data) < 32:  # salt(16) + iv(16) + ciphertext(1+)
        raise ValueError("Invalid encrypted file format")

    salt = data[:16]
    iv = data[16:32]
    ciphertext = data[32:]

    key = derive_key(password, salt)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()

    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    # PKCS7アンパディング
    if not padded_plaintext:
        raise ValueError("Decryption failed - invalid password or corrupted file")

    padding_length = padded_plaintext[-1]
    if padding_length > 16 or padding_length == 0:
        raise ValueError("Decryption failed - invalid padding")

    # パディングの検証
    for i in range(1, padding_length + 1):
        if padded_plaintext[-i] != padding_length:
            raise ValueError("Decryption failed - invalid padding")

    plaintext = padded_plaintext[:-padding_length]

    with open(output_path, 'wb') as f:
        f.write(plaintext)


def parse_args():
    parser = argparse.ArgumentParser(
        description='ファイルをAES-256-CBCで暗号化・復号化します。'
    )
    parser.add_argument('input', help='入力ファイル')
    parser.add_argument('-o', '--output', help='出力ファイル（指定しない場合は自動生成）')
    parser.add_argument('-p', '--password', help='パスワード')
    parser.add_argument('--decrypt', action='store_true', help='復号化モード')
    parser.add_argument('--password-file', help='パスワードファイル（-pより優先）')
    return parser.parse_args()


def get_password(args):
    """パスワードを取得"""
    if args.password_file:
        with open(args.password_file, 'r') as f:
            return f.read().strip()
    elif args.password:
        return args.password
    else:
        import getpass
        return getpass.getpass("Enter password: ")


def generate_output_path(input_path, decrypt):
    """出力ファイルパスを生成"""
    path = Path(input_path)
    if decrypt:
        # .enc拡張子を削除
        if path.suffix == '.enc':
            return path.with_suffix('')
        else:
            return path.with_name(path.name + '.dec')
    else:
        # .enc拡張子を追加
        return path.with_suffix(path.suffix + '.enc')


def main():
    args = parse_args()

    if not Path(args.input).exists():
        print(f"エラー: 入力ファイル '{args.input}' が見つかりません")
        return 1

    password = get_password(args)
    if not password:
        print("エラー: パスワードが指定されていません")
        return 1

    output_path = args.output or generate_output_path(args.input, args.decrypt)

    try:
        if args.decrypt:
            decrypt_file(args.input, output_path, password)
            print(f"復号化完了: {args.input} -> {output_path}")
        else:
            encrypt_file(args.input, output_path, password)
            print(f"暗号化完了: {args.input} -> {output_path}")
    except Exception as e:
        print(f"エラー: {e}")
        return 1

    return 0


if __name__ == '__main__':
    exit(main())
