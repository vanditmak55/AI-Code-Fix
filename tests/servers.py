"""Small real servers for the tests: SFTP (paramiko), FTP and FTPS (pyftpdlib)."""
import datetime
import os
import socket
import subprocess
import stat
import threading
from pathlib import Path

import paramiko
from paramiko import SFTPAttributes, SFTPHandle, SFTPServer, SFTPServerInterface
from paramiko.common import AUTH_FAILED, AUTH_SUCCESSFUL, OPEN_SUCCEEDED


# ---------------------------------------------------------------- SFTP
class _Handle(SFTPHandle):
    def stat(self):
        return SFTPAttributes.from_stat(os.fstat(self.readfile.fileno() if self.readfile else self.writefile.fileno()))

    def chattr(self, attr):
        return paramiko.SFTP_OK


def make_sftp_interface(root: Path, quirks: dict):
    """quirks: old (cannot rename over a file), fail(op, path) -> an SFTP error code or None."""
    def bad(op, path):
        return (quirks.get("fail") or (lambda op, path: None))(op, path)

    class Stub(SFTPServerInterface):
        def __init__(self, server, *a, **kw):
            super().__init__(server, *a, **kw)

        def _real(self, path):
            return str(root / os.path.normpath("/" + path).lstrip("\\/"))

        def list_folder(self, path):
            out = []
            for name in os.listdir(self._real(path)):
                a = SFTPAttributes.from_stat(os.lstat(os.path.join(self._real(path), name)))
                a.filename = name
                out.append(a)
            return out

        def stat(self, path):
            try:
                return SFTPAttributes.from_stat(os.stat(self._real(path)))
            except OSError as e:
                return SFTPServer.convert_errno(e.errno)

        def lstat(self, path):
            try:
                return SFTPAttributes.from_stat(os.lstat(self._real(path)))
            except OSError as e:
                return SFTPServer.convert_errno(e.errno)

        def rename(self, a, b):
            if bad("rename", b):
                return bad("rename", b)
            if os.path.exists(self._real(b)):
                return paramiko.SFTP_FAILURE
            os.rename(self._real(a), self._real(b))
            return paramiko.SFTP_OK

        def posix_rename(self, a, b):
            if quirks.get("old"):
                return paramiko.SFTP_OP_UNSUPPORTED
            if bad("rename", b):
                return bad("rename", b)
            os.replace(self._real(a), self._real(b))
            return paramiko.SFTP_OK

        def chattr(self, path, attr):
            if attr.st_mode is not None:
                os.chmod(self._real(path), attr.st_mode)
            return paramiko.SFTP_OK

        def open(self, path, flags, attr):
            real = self._real(path)
            if flags & (os.O_WRONLY | os.O_RDWR) and bad("write", path):
                return bad("write", path)
            try:
                binary = getattr(os, "O_BINARY", 0)
                fd = os.open(real, flags | binary, 0o666)
            except OSError as e:
                return SFTPServer.convert_errno(e.errno)
            if flags & os.O_WRONLY:
                mode = "ab" if flags & os.O_APPEND else "wb"
            elif flags & os.O_RDWR:
                mode = "a+b" if flags & os.O_APPEND else "r+b"
            else:
                mode = "rb"
            f = os.fdopen(fd, mode)
            h = _Handle(flags)
            h.filename = real
            h.readfile = f
            h.writefile = f
            return h

        def remove(self, path):
            try:
                os.remove(self._real(path))
            except OSError as e:
                return SFTPServer.convert_errno(e.errno)
            return paramiko.SFTP_OK

        def mkdir(self, path, attr):
            try:
                os.mkdir(self._real(path))
            except OSError as e:
                return SFTPServer.convert_errno(e.errno)
            return paramiko.SFTP_OK

        def canonicalize(self, path):
            return "/" + os.path.normpath("/" + path).replace("\\", "/").lstrip("/")

    return Stub


class _Auth(paramiko.ServerInterface):
    def __init__(self, user, password, pubkey, root=None):
        self.user, self.password, self.pubkey, self.root = user, password, pubkey, root

    def check_channel_exec_request(self, channel, command):
        """With a root, commands really run, with that folder as the home of the user."""
        if not self.root:
            return False
        env = {"HOME": str(self.root), "PATH": f"{self.root}/bin:/usr/bin:/bin"}

        def go():
            p = subprocess.Popen(command.decode(), shell=True, cwd=self.root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

            def pump():
                for data in iter(lambda: p.stdout.read1(65536), b""):
                    channel.sendall(data)

            t = threading.Thread(target=pump, daemon=True)
            t.start()
            code = p.wait()
            t.join(0.5)  # like a real server: something left running keeps the line open, not the exit code
            channel.send_exit_status(code)
            if not t.is_alive():
                channel.close()

        threading.Thread(target=go, daemon=True).start()
        return True

    def check_channel_request(self, kind, chanid):
        return OPEN_SUCCEEDED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        return AUTH_SUCCESSFUL if (self.password is not None and username == self.user and password == self.password) else AUTH_FAILED

    def check_auth_publickey(self, username, key):
        return AUTH_SUCCESSFUL if (self.pubkey is not None and username == self.user and key == self.pubkey) else AUTH_FAILED


class SftpTestServer:
    def __init__(self, root: Path, user="deploy", password="pw-123", pubkey=None, host_key=None, port=0, shell=False):
        self.shell = shell
        self.quirks = {}
        self.root, self.user, self.password, self.pubkey = Path(root), user, password, pubkey
        self.host_key = host_key or paramiko.ECDSAKey.generate()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.transports = []
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        self.sock.settimeout(0.2)
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            t = paramiko.Transport(conn)
            t.add_server_key(self.host_key)
            t.set_subsystem_handler("sftp", SFTPServer, make_sftp_interface(self.root, self.quirks))
            try:
                t.start_server(server=_Auth(self.user, self.password, self.pubkey, self.root if self.shell else None))
            except Exception:
                continue
            self.transports.append(t)

    def close(self):
        self.stop = True
        for t in self.transports:
            try:
                t.close()
            except Exception:
                pass
        self.sock.close()


# ---------------------------------------------------------------- FTP and FTPS
def self_signed_cert(path: Path) -> Path:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    return path


class FtpTestServer:
    def __init__(self, root: Path, user="deploy", password="pw-123", tls_cert: Path | None = None, without: tuple = (), **over):
        from pyftpdlib.authorizers import DummyAuthorizer
        from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler
        from pyftpdlib.servers import FTPServer

        auth = DummyAuthorizer()
        auth.add_user(user, password, str(root), perm="elradfmwMT")
        if tls_cert:
            class H(TLS_FTPHandler):
                pass
            H.certfile = str(tls_cert)
            H.tls_control_required = True
            H.tls_data_required = True
        else:
            class H(FTPHandler):
                pass
        H.authorizer = auth
        H.proto_cmds = {k: v for k, v in H.proto_cmds.items() if k not in without}
        for k, v in over.items():
            setattr(H, k, v)
        H.passive_ports = None
        self.srv = FTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.address[1]
        self.t = threading.Thread(target=lambda: self.srv.serve_forever(timeout=0.2, handle_exit=False), daemon=True)
        self.t.start()

    def close(self):
        self.srv.close_all()
