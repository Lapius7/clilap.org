"""python3 -m unittest discover net"""
import os, socket, sys, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server as net

LOCAL = (socket.AF_INET, '127.0.0.1')
real_resolve = net.resolve_public


class Target(BaseHTTPRequestHandler):
    """/to/<URL> へのリダイレクトと、ふつうの応答だけを返す試験用のサーバー"""
    hits = []
    def log_message(self, *a): pass
    def do_GET(self):
        Target.hits.append(self.path)
        if self.path.startswith('/to/'):
            self.send_response(302)
            self.send_header('Location', self.path[4:])
        else:
            self.send_response(200)
            self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Length', '0')
        self.end_headers()
    do_HEAD = do_GET


class GuardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = HTTPServer(('127.0.0.1', 0), Target)
        cls.port = cls.target.server_port
        threading.Thread(target=cls.target.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.target.shutdown(); cls.target.server_close()

    def setUp(self):
        Target.hits.clear()
        # public.test だけを試験用のサーバーへ通し、ほかは本物の検査にかける
        patch = mock.patch.object(net, 'resolve_public',
            lambda host, port: [LOCAL] if host == 'public.test' else real_resolve(host, port))
        patch.start(); self.addCleanup(patch.stop)

    def test_public_ip(self):
        for ip in ('127.0.0.1', '0.0.0.0', '10.0.0.1', '100.64.0.1', '169.254.169.254', '172.31.0.1', '192.168.0.1',
                   '224.0.0.1', '255.255.255.255', '::1', '::', '::ffff:10.0.0.1', '64:ff9b::7f00:1', 'fd00::1',
                   'fe80::1', '2002:7f00:1::', '2001:db8::1', 'example.com'):
            self.assertFalse(net.is_public_ip(ip), ip)
        for ip in ('8.8.8.8', '1.1.1.1', '2606:4700:4700::1111'):
            self.assertTrue(net.is_public_ip(ip), ip)

    def test_resolve_rejects_any_internal_address(self):
        infos = [(socket.AF_INET, 1, 6, '', (ip, 443)) for ip in ('8.8.8.8', '10.0.0.1')]
        with mock.patch('socket.getaddrinfo', return_value=infos), self.assertRaises(net.BlockedHost):
            real_resolve('a.example', 443)
        for host in ('127.0.0.1', '127.1', '0x7f.1', '2130706433', '::1', 'localhost'):
            with self.assertRaises(net.BlockedHost, msg=host): real_resolve(host, 80)

    def test_own_address_only_on_web_ports(self):
        infos = [(socket.AF_INET, 1, 6, '', ('8.8.8.8', 0))]
        with mock.patch('socket.getaddrinfo', return_value=infos), mock.patch.object(net, '_is_own_address', return_value=True):
            self.assertEqual(real_resolve('a.example', 443), [(socket.AF_INET, '8.8.8.8')])
            with self.assertRaises(net.BlockedHost): real_resolve('a.example', 3306)
        self.assertTrue(net._is_own_address(*LOCAL))
        self.assertFalse(net._is_own_address(socket.AF_INET, '8.8.8.8'))

    def test_commands_reject_internal_hosts(self):
        url = f'127.0.0.1:{self.port}'
        for text in (net.do_sec(f'http://{url}', True), net.do_redirect(f'http://{url}', True),
                     net.do_portcheck('127.0.0.1', str(self.port), True), net.do_ssl('localhost', True),
                     net.do_robots('localhost', True)):
            self.assertIn(net.BLOCKED_MESSAGE, text)
        self.assertEqual(Target.hits, [])

    def test_redirects_are_checked(self):
        base = f'http://public.test:{self.port}'
        self.assertIn('X-Frame-Options', str(net._SEC_HEADERS))
        self.assertIn('DENY', net.do_sec(f'{base}/to/{base}/end', True))
        Target.hits.clear()
        inner = f'{base}/to/http://127.0.0.1:{self.port}/inner'
        self.assertIn(net.BLOCKED_MESSAGE, net.do_sec(inner, True))
        self.assertIn(net.BLOCKED_MESSAGE, net.do_redirect(inner, True))
        self.assertNotIn('/inner', Target.hits)
        for to in ('file:///etc/passwd', 'ftp://127.0.0.1/'):
            self.assertIn('エラー', net.do_sec(f'{base}/to/{to}', True))

    def test_dns_all_takes_only_names(self):
        with mock.patch('subprocess.run') as run:
            for domain in ('@127.0.0.1', '-f/etc/passwd', '+trace', 'a b'):
                self.assertIn('無効なドメイン', net.do_dns_all(domain, True))
            run.assert_not_called()
            net.do_dns_all('xn--wgv71a.example_x.com', True)
            run.assert_called()


if __name__ == '__main__':
    unittest.main()
