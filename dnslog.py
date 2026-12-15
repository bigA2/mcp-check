"""Fake DNS for the deception box: logs every name a package tries to resolve, answers 10.66.0.1 (unreachable)."""
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', 53)); log = open(sys.argv[1], 'a', buffering=1)
while True:
    d, a = s.recvfrom(512)
    try:
        i, labels = 12, []
        while d[i]: labels.append(d[i + 1:i + 1 + d[i]].decode('ascii', 'replace')); i += d[i] + 1
        log.write('%.3f %s\n' % (time.time(), '.'.join(labels)))
        q = d[12:i + 5]
        s.sendto(d[:2] + b'\x81\x80' + d[4:6] + b'\x00\x01\x00\x00\x00\x00' + q + b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04' + bytes([10, 66, 0, 1]), a)
    except Exception: pass
