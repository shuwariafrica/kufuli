"""A TCP proxy between tpm2-tss's swtpm TCTI and swtpm, forwarding its command and control ports and recording every
byte of the command port, both ways, to a capture file: the TPM unit reads it to show what crossed the interface.
Usage: python3 -I proxy.py <listen-port> <swtpm-port> <capture-file>; the control port is each port plus one."""
import socket, sys, threading

def pipe(src, dst, capture):
    while True:
        data = src.recv(65536)
        if not data:
            break
        if capture is not None:
            with lock:
                capture.write(data)
                capture.flush()
        dst.sendall(data)
    for s in (src, dst):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

def serve(listen, target, capture):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", listen))
    server.listen(4)
    while True:
        client, _ = server.accept()
        upstream = socket.create_connection(("127.0.0.1", target))
        for a, b in ((client, upstream), (upstream, client)):
            threading.Thread(target=pipe, args=(a, b, capture), daemon=True).start()

lock = threading.Lock()
listen, target, path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
capture = open(path, "wb")
threading.Thread(target=serve, args=(listen + 1, target + 1, None), daemon=True).start()
serve(listen, target, capture)
