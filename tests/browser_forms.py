"""Optional regression tests for the actual embedded UI. All requests stay local."""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import netifay as n
import test_reliability


class Forms(unittest.TestCase):
    def test_mobile_forms(self):
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH'))
            page = browser.new_page(viewport={'width': 390, 'height': 845})
            errors = []
            page.on('pageerror', lambda exc: errors.append(str(exc)))
            data = dict(list=dict(tunnels=[], system=dict(
                hostname='test', version=n.VERSION, core=True, bh_core=True, cores={e: True for e in n.GEN})),
                traffic=n.a_traffic({}), ip_info={'public': {}, 'ifaces': []})

            def route(request):
                key = request.request.url.split('/')[-1]
                if not key:
                    request.fulfill(content_type='text/html', body=n.HTML)
                else:
                    request.fulfill(json={'ok': True, 'data': data.get(key, {})})

            page.route('**/*', route)
            page.goto('http://localhost/')
            for lang in ('fa', 'en', 'zh', 'ru'):
                with self.subTest(lang=lang):
                    page.evaluate("lang=>localStorage.setItem('nf-lang',lang)", lang)
                    page.reload()
                    page.wait_for_function("()=>S.sys&&S.sys.hostname==='test'")
                    page.evaluate("""()=>{
                      window.saved=[];
                      api=async(k,p)=>{
                        if(['update','create'].includes(k))saved.push(p);
                        return {tunnels:[],system:S.sys}
                      }
                    }""")
                    for width in (320,360,375,390,412,768,1366):
                        page.set_viewport_size(dict(width=width,height=845))
                        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"),width,(lang,width))
                        if width <= 720:
                            menu = page.locator('#menuBtn')
                            rect = menu.bounding_box()
                            self.assertGreaterEqual(rect['x'],0)
                            self.assertLessEqual(rect['x']+rect['width'],width)
                            menu.click()
                            self.assertTrue(page.locator('#nav').is_visible())
                            menu.click()
                            self.assertFalse(page.locator('#nav').is_visible())
                    page.set_viewport_size(dict(width=390,height=845))
                    self.check_form(page)
            browser.close()
            self.assertEqual(errors, [])

    def check_form(self, page):
        fixture = test_reliability.Reliability()
        fixture.setUp()
        try:
            with patch.multiple(n, resolve_check=lambda *a: ('192.0.2.1','192.0.2.2'),
                                resolve_ipv4=lambda *a: '192.0.2.2', host_networks=lambda: []):
                params = dict(fixture.request, mode='gre', local_domain='l.example.org',
                              remote_domain='r.example.org', gre_ip='10.1.0.1', mtu=1380, heartbeat=30)
                name = n.a_create(params)['name']
                before = n.a_get(dict(name=name))
                update = page.evaluate("""async t=>{
                    S.form=t;go('form');saved=[];
                    await submitForm({preventDefault(){}});
                    return saved[0]
                }""", before)
                self.assertEqual(update["revision"], before["revision"])
                n.a_update(update)
                after = n.load_tunnel(name)
                self.assertEqual(after['mtu'], 1380)
                self.assertEqual(after['heartbeat'], 30)
                for role_first in (True, False):
                    new = page.evaluate("""async roleFirst=>{
                        S.form=null;go('form');saved=[];
                        const role=()=>$('#roleSeg [data-r=kharej]').click();
                        const engine=()=>$('#engSeg [data-e=backhaul]').click();
                        if(roleFirst){role();engine()}else{engine();role()}
                        $('#modeSeg [data-m=direct]').click();
                        const form=$('#tf');form.remote_host.value='demo.example.org';
                        form.port.value='3080';$('#bulkPorts').value='9080';
                        await submitForm({preventDefault(){}});
                        return saved[0]
                    }""", role_first)
                    self.assertEqual(n.build_bh(new)['role'], 'kharej')
                    self.assertEqual(int(new['heartbeat']), 40)
                self.assertEqual(page.evaluate("""()=>{
                    S.form=null;go('form');$('#bulkType').value='udp';
                    $('#engSeg [data-e=xray]').click();$('#bulkPorts').value='9080';
                    addBulk();return S.ff.services[0].type
                }"""), 'tcp')
                self.assertEqual(page.evaluate("""async()=>{
                    S.form=null;go('form');saved=[];
                    $('#engSeg [data-e=backhaul]').click();$('#modeSeg [data-m=direct]').click();
                    $('#tf').port.value='5010';$('#bulkPorts').value='9010';
                    await submitForm({preventDefault(){}});go('guide');
                    await new Promise(resolve=>setTimeout(resolve,2000));
                    return [saved.length,S.tab]
                }"""), [1, 'guide'])
        finally:
            fixture.doCleanups()


if __name__ == '__main__':
    unittest.main()
