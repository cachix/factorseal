"""Simulate Desktop as the unprivileged user in the FactorSeal NixOS VM."""

import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

import dbus


NAME = "dev.factorseal.SudoEnrollment"
service = dbus.Interface(
    dbus.SystemBus().get_object(NAME, "/dev/factorseal/SudoEnrollment"), NAME
)
uid = os.getuid().to_bytes(4, "big")
sudo_rs = sys.argv[1] == "sudo-rs"
version = subprocess.check_output(["sudo", "-V"], text=True)
assert ("sudo-rs" in version) == sudo_rs, version


def sudo(*flags):
    return ["sudo", "-k", "-S", "-p", "PASSWORD", *flags, "id", "-u"]


def sign(key, message):
    payload = key.with_suffix(".payload")
    payload.write_bytes(message)
    return subprocess.check_output(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", payload]
    )


def enroll(key, *, listen=True):
    subprocess.check_call(["openssl", "genpkey", "-algorithm", "ML-DSA-65", "-out", key])
    public = subprocess.check_output(
        ["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"]
    )[-1952:]
    fingerprint = hashlib.sha256(public).digest()
    listener = socket.socket(socket.AF_UNIX)
    if listen:
        listener.bind(b"\0factorseal-sudo-v1/1000/" + fingerprint)
        listener.listen()
        listener.settimeout(10)
    challenge = service.BeginEnrollment(dbus.ByteArray(public))
    proof = sign(key, b"factorseal/sudo-enrollment/v1\0" + uid + bytes(challenge) + fingerprint)
    service.FinishEnrollment(challenge, dbus.ByteArray(proof))
    # The privileged service checks the listener before committing the key.
    with listener.accept()[0] as probe:
        assert probe.recv(1) == b""
    return listener


def request(client):
    client.settimeout(10)
    domain = b"factorseal/sudo-approval/v1\0"
    header = client.recv(len(domain) + 4 + 32 + 2, socket.MSG_WAITALL)
    assert header.startswith(domain + uid)
    size = int.from_bytes(header[-2:], "big")
    invocation = client.recv(size, socket.MSG_WAITALL)
    assert len(invocation) == size
    return header, invocation


def approve(listener, key, *, login=False, replace=False, revoke=False, long_arg=None):
    args = sudo("-i") if login else sudo()
    if long_arg:
        args = ["sudo", "-k", "-S", "echo", long_arg]
    with subprocess.Popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as command:
        with listener.accept()[0] as client:
            header, invocation = request(client)
            if long_arg:
                assert invocation == f'sudo "-k" "-S" "echo" "{long_arg}"'.encode()
            else:
                assert b'"id" "-u"' in invocation
                assert (b'"-i"' in invocation) == login
            if replace:
                enroll(key.with_name("replacement")).close()
            if revoke:
                service.RevokeEnrollment(service.GetEnrollment()[1])
            client.sendall(sign(key, header + invocation))
        output, error = command.communicate(timeout=15)
        assert b"PASSWORD" not in error, error
        if replace or revoke:
            assert command.returncode != 0, "accepted an approval from an obsolete key"
        else:
            expected = long_arg.encode() if long_arg else b"0"
            assert command.returncode == 0 and output.strip() == expected, (output, error)


def decline_edit(listener):
    args = ["sudoedit", "-k", "-S", "/etc/hosts"]
    with subprocess.Popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as command:
        with listener.accept()[0] as client:
            _, invocation = request(client)
            assert invocation == b'sudoedit "-k" "-S" "/etc/hosts"', invocation
        command.communicate(timeout=10)
        assert command.returncode != 0


def busy(listener):
    with subprocess.Popen(
        sudo(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as command:
        with listener.accept()[0] as client:
            request(client)
            client.sendall(b"factorseal/sudo-busy/v1")
        _, error = command.communicate(timeout=10)
        assert command.returncode != 0 and b"another sudo request" in error, error


with tempfile.TemporaryDirectory() as work:
    key = Path(work) / "vault"
    try:
        enroll(key, listen=False)
    except dbus.DBusException as error:
        assert "unavailable" in str(error), error
    else:
        raise AssertionError("enrolled without a listener")
    assert bytes(service.GetEnrollment()[1]) == b""
    assert subprocess.check_output(sudo(), input=b"vm-password\n").strip() == b"0"
    with enroll(key) as listener:
        approve(listener, key)
        # sudo-rs uses a distinct sudo-i PAM service for login shells.
        approve(listener, key, login=True)
        decline_edit(listener)
        busy(listener)
        approve(listener, key, long_arg="a" * 2100)
        oversized = subprocess.run(
            ["sudo", "-k", "-S", "echo", "x" * 33000],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
        )
        assert oversized.returncode != 0 and b"Shorten" in oversized.stderr, oversized.stderr
        original = bytes(service.GetEnrollment()[1])
        approve(listener, key, replace=True)
    # Once enrolled, an unavailable listener must never fall back to a password.
    assert subprocess.run(sudo(), input=b"vm-password\n", timeout=15).returncode != 0
    replacement = bytes(service.GetEnrollment()[1])
    assert len(replacement) == 32 and replacement != original
    for invalid, reason in [(original, "key changed"), (replacement[:-1], "Invalid sudo key fingerprint")]:
        try:
            service.RevokeEnrollment(dbus.ByteArray(invalid))
        except dbus.DBusException as error:
            assert reason in str(error), error
            assert bytes(service.GetEnrollment()[1]) == replacement
        else:
            raise AssertionError("removed a key with a stale or malformed fingerprint")
    # Recovery works without the old vault or a running listener.
    service.RevokeEnrollment(dbus.ByteArray(replacement))
    assert bytes(service.GetEnrollment()[1]) == b""
    assert subprocess.check_output(sudo(), input=b"vm-password\n").strip() == b"0"
    with enroll(key) as listener:
        approve(listener, key, revoke=True)
    assert bytes(service.GetEnrollment()[1]) == b""
    assert subprocess.check_output(sudo(), input=b"vm-password\n").strip() == b"0"
