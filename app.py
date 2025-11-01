import socket
import threading
import socketserver
import struct
import os

# --- THAY ĐỔI CHÍNH Ở ĐÂY ---
# Đọc cấu hình từ biến môi trường (Environment Variables)
# Nếu không tìm thấy, dùng giá trị mặc định ('' cho user/pass, 8080 cho port)
PROXY_USER = os.environ.get('PROXY_USER', '')
PROXY_PASS = os.environ.get('PROXY_PASS', '')

# Render cung cấp port qua biến 'PORT'. 
# Nếu chạy local mà không set biến này, nó sẽ mặc định dùng port 8080.
PROXY_HOST = '0.0.0.0' # Luôn dùng 0.0.0.0 để host
PROXY_PORT = int(os.environ.get('PORT', 8080))
# --- KẾT THÚC THAY ĐỔI ---


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    pass

class Socks5RequestHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            # 1. Negotiation
            header = self.request.recv(2)
            version, nmethods = struct.unpack("!BB", header)
            if version != 5:
                return
            
            methods = self.request.recv(nmethods)
            
            # Check for authentication method
            # 0x02: User/Pass, 0x00: No Auth
            auth_method = 0x02 if PROXY_USER and PROXY_PASS else 0x00 
            if auth_method not in methods:
                self.request.sendall(struct.pack("!BB", 5, 255)) # 255: No acceptable methods
                return
            self.request.sendall(struct.pack("!BB", 5, auth_method))

            # 2. Authentication
            if auth_method == 0x02:
                auth_header = self.request.recv(2)
                ver, ulen = struct.unpack("!BB", auth_header)
                if ver != 1: return
                
                username = self.request.recv(ulen).decode('utf-8')
                plen = struct.unpack("!B", self.request.recv(1))[0]
                password = self.request.recv(plen).decode('utf-8')

                if username == PROXY_USER and password == PROXY_PASS:
                    self.request.sendall(struct.pack("!BB", 1, 0)) # 0: Success
                else:
                    self.request.sendall(struct.pack("!BB", 1, 1)) # 1: Failure
                    return
            
            # 3. Request
            req_header = self.request.recv(4)
            version, cmd, rsv, atyp = struct.unpack("!BBBB", req_header)
            
            if cmd != 1: # 1: CONNECT
                return
            
            if atyp == 1: # IPv4
                remote_addr = socket.inet_ntoa(self.request.recv(4))
            elif atyp == 3: # Domain name
                domain_len = self.request.recv(1)[0]
                remote_addr = self.request.recv(domain_len).decode('utf-8')
            elif atyp == 4: # IPv6
                remote_addr = socket.inet_ntop(socket.AF_INET6, self.request.recv(16))
            else:
                return

            remote_port = struct.unpack('!H', self.request.recv(2))[0]

            # 4. Connect to destination
            remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            remote.connect((remote_addr, remote_port))

            bind_addr, bind_port = remote.getsockname()
            reply = struct.pack("!BBBB", 5, 0, 0, 1) + socket.inet_aton(bind_addr) + struct.pack("!H", bind_port)
            self.request.sendall(reply)

            # 5. Relay data
            self.relay(self.request, remote)

        except Exception:
            pass # Lặng lẽ bỏ qua lỗi
        finally:
            self.request.close()

    def relay(self, client, remote):
        import select
        try:
            while True:
                r, w, e = select.select([client, remote], [], [])
                if client in r:
                    data = client.recv(4096)
                    if not data: break
                    if remote.send(data) <= 0: break
                if remote in r:
                    data = remote.recv(4096)
                    if not data: break
                    if client.send(data) <= 0: break
        finally:
            remote.close()

if __name__ == '__main__':
    auth_status = "với xác thực" if PROXY_USER else "không cần xác thực"
    print(f"Proxy server đang chạy tại {PROXY_HOST}:{PROXY_PORT} ({auth_status}). 🚀")
    with ThreadingTCPServer((PROXY_HOST, PROXY_PORT), Socks5RequestHandler) as server:
        server.serve_forever()
