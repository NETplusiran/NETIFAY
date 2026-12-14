"""Regression tests. No root, live tunnel, systemd or network required."""
import copy
import io
import tarfile
import zipfile
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import netifay as n


class Reliability(unittest.TestCase):
    def test_stop_with_unavailable_cron(self):
        self.create()
        view = dict(n.a_get(dict(name=self.name)),op='stop')
        with patch.object(n,'load_tunnel',return_value=dict(view,mode='gre')), \
                patch.object(n,'cron_lines',side_effect=n.ApiError('read failed')):
            self.assertTrue(n.ACTIONS['action'](view)['warning'])
            self.assertEqual(self.units[self.unit][1],'inactive')
            self.reject=lambda c:c[1]=='stop'
            self.assertRaises(n.ApiError,n.ACTIONS['action'],view)

    def test_upgrade_trailing_spaces(self):
        self.create()
        for ipt in (True,False):
            self.jobs.append(n._watch_job(self.name,ipt,True)+'  \t')
            n._upgrade_watchers([self.name])
            self.assertEqual(self.jobs[-1],n._watch_job(self.name,ipt))

    def test_custom_watcher_survives_edit(self):
        self.create()
        for ipt in (True,False):
            custom='15 * * * * /custom # '+n._watch_job(self.name,ipt).split('# ')[-1]
            self.jobs.append(custom)
            for _ in range(2):
                if ipt:
                    n.ipt_watch_set(self.name,True)
                else:
                    n.watcher_add(self.name)
            self.assertEqual(self.jobs.count(n._watch_job(self.name,ipt)),1)
            self.assertIn(custom,self.jobs)
            if ipt:
                n.ipt_watch_set(self.name,False)
            else:
                n.watcher_remove(self.name)
            self.assertIn(custom,self.jobs)

    def test_watch_jobs_honor_stop_and_lock(self):
        self.create()
        marker = self.root/'called'
        for ipt in (True,False):
            with patch.object(n,'engine_of',return_value='iptables' if ipt else 'backhaul'):
                script = Path(n.p_cfg(self.name,'iptables') if ipt else n.p_gre(self.name))
                script.parent.mkdir(exist_ok=True)
                script.write_text('echo "$1" > "' + str(marker) + '"')
                Path(n.p_service(self.name)).touch()
                job = n._watch_job(self.name,ipt).split(None,5)[5]
                def invoke(status):
                    # Only the temporary marker script can run. No host service calls.
                    proc = subprocess.Popen(['/bin/sh','-c','systemctl() { return %d; }; '%status+job])
                    return proc.wait(timeout=5)
                self.assertNotEqual(invoke(3),0)
                self.assertFalse(marker.exists())
                with n._watch_stop_lock(self.name):
                    self.assertNotEqual(invoke(0),0)
                    self.assertFalse(marker.exists())
                self.assertEqual(invoke(0),0)
                self.assertEqual(marker.read_text().strip(),'watch' if ipt else '')
                marker.unlink()

    def test_watch_upgrade_preserves_custom_jobs(self):
        self.create()
        custom = '15 * * * * /custom # gre-rathole-'+self.name
        self.jobs.extend([custom,n._watch_job(self.name,False,True)])
        n._upgrade_resets()
        self.assertEqual(self.jobs[-2:],[custom,n._watch_job(self.name)])
        before = self.jobs.copy()
        n._upgrade_resets()
        self.assertEqual(self.jobs,before)

    def test_group_restart_only_active(self):
        self.create()
        other=n.a_create(dict(self.request,port=3082,services=[dict(port=9200,type='tcp')]))['name']
        self.units[self.unit]=('enabled','inactive')
        self.units[n.svc(other)]=('disabled','active')
        self.calls.clear()
        log=n.a_restart_all({})['log']
        self.assertIn(self.name+': skipped (inactive)',log)
        self.assertIn(other+': OK',log)
        self.assertEqual([c for c in self.calls if c[1] in ('restart','try-restart')],
                         [['systemctl','try-restart',n.svc(other)]])
        self.assertEqual(self.units[self.unit],('enabled','inactive'))

    def test_route_switch_after_missing_adapter(self):
        n.traffic_tick(100,'eth0',{'eth0':(1000,0),'eth1':(2000,0)},10)
        n.traffic_tick(110,'eth0',{'eth0':(1100,0)},10)
        n.traffic_tick(120,'eth1',{'eth0':(1100,0),'eth1':(2100,0)},10)
        self.assertEqual(n.TRAFFIC['total'],[200,0])

    def test_late_adapter_reboot(self):
        n.traffic_load()
        n.traffic_tick(100,'',{'eth0':(1000,0),'eth1':(2000,0)},10)
        n.traffic_tick(110,'',{'eth0':(30,0)},105)
        n.traffic_save()
        n.traffic_load()
        n.traffic_tick(120,'',{'eth0':(40,0),'eth1':(70,0),'eth2':(9999,0)},105)
        self.assertEqual(n.TRAFFIC['total'],[110,0])

    def test_reserved_save_then_reboot(self):
        n.traffic_load()
        n.traffic_tick(100,'eth0',{'eth0':(1000,0)},10)
        n.traffic_tick(110,'eth0',{'eth0':(1100,0)},10)
        n.traffic_save()
        n.traffic_tick(120,'eth0',{'eth0':(1200,0)},10)
        with patch.object(n,'write_file',side_effect=OSError(28,'full')):
            n.traffic_save()
        self.assertEqual(json.loads(Path(n.TRAFFIC_FILE).read_text())['total'],[200,0])
        n.traffic_load()
        n.traffic_tick(130,'eth0',{'eth0':(30,0)},125)
        self.assertEqual(n.TRAFFIC['total'],[230,0])

    def test_save_warning_and_retry(self):
        n.traffic_load()
        n.traffic_tick(100,'eth0',{'eth0':(10,0)},10)
        n.traffic_save()
        before=Path(n.TRAFFIC_FILE).read_bytes()
        n.traffic_tick(110,'eth0',{'eth0':(25,0)},10)
        with patch.object(n,'write_file',side_effect=OSError('full')), patch.object(n,'_save_reserved_traffic',side_effect=OSError('full')):
            n.traffic_save()
        self.assertTrue(n.a_traffic({})['unsaved'])
        self.assertEqual(Path(n.TRAFFIC_FILE).read_bytes(),before)
        n.traffic_save()
        self.assertFalse(n.a_traffic({})['unsaved'])
        self.assertEqual(json.loads(Path(n.TRAFFIC_FILE).read_text())['total'],[15,0])

    def test_multi_interface_independent_resets(self):
        for tm,a,b in [(100,5000,100000),(110,50,100100)]:
            n.traffic_tick(tm,'',{'eth0':(a,b),'eth1':(b,a),'*':(a+b,a+b)},5)
        self.assertEqual(n.TRAFFIC['total'],[150,150])

    def test_adapter_gap_across_save(self):
        self.assertTrue(n.traffic_load())
        n.traffic_tick(100,'',{'eth0':(5000,0),'eth1':(100000,0)},5)
        n.traffic_tick(110,'',{'eth0':(5100,0)},5)
        n.traffic_save()
        n.TRAFFIC['last'].clear()
        self.assertTrue(n.traffic_load())
        n.traffic_tick(120,'',{'eth0':(5200,0),'eth1':(100100,0),'eth2':(999999,0)},5)
        self.assertEqual(n.TRAFFIC['total'],[300,0])
        self.assertEqual(n.TRAFFIC['missing'],{})

    def test_live_sample_gap(self):
        def row(v):
            return 'header\nheader\neth0: '+str(v)+' 0 0 0 0 0 0 0 0'
        with patch.object(n,'_net_iface',return_value='eth0'), patch.object(n,'_cpu_times',return_value=[]), \
                patch.object(n,'read_file',side_effect=[row(1000000000),'',row(1000000400)]), \
                patch.object(n.time,'monotonic',side_effect=[100,102,104]), \
                patch.object(n.time,'sleep',side_effect=[None,None,SystemExit]), patch.dict(n.NET):
            self.assertRaises(SystemExit,n.cpu_sampler)
            self.assertEqual(n.NET['rx'],100)

    def test_traffic_ready_vs_zero(self):
        with patch('builtins.open',side_effect=OSError('transient')):
            self.assertFalse(n.traffic_load())
        self.assertEqual(n.a_traffic({}),{'ready':False})
        self.assertTrue(n.traffic_load())
        n.traffic_tick(100,"eth0",{},10)
        self.assertEqual(n.a_traffic({}),{"ready":False,"waiting_sample":True})
        n.traffic_tick(110,"eth0",{"eth0":(0,0)},10)
        report=n.a_traffic({})
        self.assertTrue(report['ready'])
        self.assertEqual(report['total'],{'rx':0,'tx':0})

    def test_traffic_io_retry_and_shutdown(self):
        path = Path(n.TRAFFIC_FILE)
        original = json.dumps(dict(last={'eth0':[20,30]}, slots={}, total=[500,600], boot=100, t=500))
        path.write_text(original)
        n.traffic_save()
        self.assertEqual(path.read_text(), original)
        with patch('builtins.open', side_effect=OSError('temporary read failure')):
            self.assertFalse(n.traffic_load())
        n.traffic_save()
        self.assertEqual(path.read_text(), original)
        self.assertTrue(n.traffic_load())
        n.traffic_tick(510,'eth0',{'eth0':(30,50)},100)
        n.traffic_save()
        self.assertEqual(json.loads(path.read_text())['total'],[510,620])

    def test_traffic_failed_quarantine(self):
        path = Path(n.TRAFFIC_FILE)
        path.write_text('broken')
        with patch.object(n.os,'replace',side_effect=OSError('busy')):
            self.assertFalse(n.traffic_load())
        n.traffic_save()
        self.assertEqual(path.read_text(),'broken')
        self.assertTrue(n.traffic_load())
        self.assertEqual(Path(str(path)+'.bad').read_text(),'broken')

    def test_traffic_unknown_boot_then_reboot(self):
        for tm, boot, rx in [(1000,100,900),(1100,0,50),(1105,0,55),(1110,1050,60)]:
            n.traffic_tick(tm,'eth0',{'eth0':(rx,2*rx)},boot)
        self.assertEqual(n.TRAFFIC['total'],[60,120])
        self.assertEqual(n.TRAFFIC['boot'],1050)

    def test_traffic_unknown_boot_same_session(self):
        for tm, boot, rx in [(1000,100,900),(1010,0,950),(1020,100,975)]:
            n.traffic_tick(tm,'eth0',{'eth0':(rx,0)},boot)
        self.assertEqual(n.TRAFFIC['total'],[75,0])

    def test_guard_stop_during_check(self):
        self.create()
        def run(cmd, **kwargs):
            if cmd == ['mock-check']:
                n.ACTIONS['action'](dict(n.a_get(dict(name=self.name)),op='stop'))
                return 1, ''
            return self.command(cmd,**kwargs)
        item = ('tunnel',self.name,self.unit,['mock-check'],'restart')
        with patch.object(n,'_guard_items',return_value=[item]), patch.object(n,'run',side_effect=run) as calls:
            n.guard_once()
            self.assertFalse(any(c.args[0][1:2] in (['restart'],['try-restart']) for c in calls.call_args_list))
        self.assertEqual(self.units[self.unit][1],'inactive')

    def test_guard_active_repair(self):
        self.create()
        item = ('tunnel',self.name,self.unit,['mock-check'],'restart')
        self.reject = lambda cmd: cmd == ['mock-check']
        with patch.object(n,'_guard_items',return_value=[item]), patch.object(n,'_guard_log'), \
                patch.dict(n.GUARD,{'next':{}}):
            n.guard_once()
        self.assertIn(['systemctl','try-restart',self.unit],self.calls)

    def test_scheduled_reset_respects_stop_and_upgrade(self):
        self.create()
        n.restart_cron_set(self.name,'1h')
        path = Path(n.p_reset(self.name))
        current = path.read_text()
        self.assertIn('systemctl try-restart '+self.unit, current)
        path.write_text('#! /bin/bash\nsystemctl daemon-reload\nsystemctl restart '+self.unit+'\n')
        n._upgrade_resets()
        self.assertEqual(path.read_text(), current)
        view = n.a_get(dict(name=self.name))
        n.ACTIONS['action'](dict(view,op='stop'))
        self.assertEqual(self.units[self.unit][1],'inactive')
        self.assertEqual(n.restart_cron_get(self.name),'1h')
        n.ACTIONS['action'](dict(view,op='start'))
        self.assertEqual(self.units[self.unit][1],'active')
        path.write_text('# custom script')
        n._upgrade_resets()
        self.assertEqual(path.read_text(),'# custom script')

    def test_action_recreated_tunnel(self):
        self.create()
        old = n.a_get(dict(name=self.name))
        n.ACTIONS['delete'](old)
        n.a_create(dict(self.request,services=[dict(port=9797,type='tcp')]))
        for op in ('start','stop','restart'):
            for form in (old,dict(name=self.name)):
                self.assertRaises(n.ApiError,n.ACTIONS['action'],dict(form,op=op))
        self.assertEqual(self.units[self.unit][1],'active')
        n.ACTIONS['action'](dict(n.a_get(dict(name=self.name)),op='stop'))
        self.assertEqual(self.units[self.unit][1],'inactive')

    def test_action_edited_client(self):
        self.client_setup()
        old = n.a_cl_get(dict(name='demo'))
        n.ACTIONS['cl_save'](dict(old,edit=True,ports='8081'))
        for op in ('start','stop','restart'):
            for form in (old,dict(name='demo')):
                self.assertRaises(n.ApiError,n.ACTIONS['cl_action'],dict(form,op=op))
        self.assertEqual(self.units[n.cl_unit('demo')],('enabled','active'))
        n.ACTIONS['cl_action'](dict(n.a_cl_list({})['items'][0],op='stop'))
        self.assertEqual(self.units[n.cl_unit('demo')],('disabled','inactive'))

    def test_template_stale_edit(self):
        d = 'example.org'
        n.sites_save({d:dict(template='blog')})
        n.write_site(d,'blog')
        old = dict(domain=d,revision=n._site_revision(d,n.sites_load()[d]))
        n.ACTIONS['ssl_template'](dict(old,template='soon'))
        for form in (old,dict(domain=d)):
            self.assertRaises(n.ApiError,n.ACTIONS['ssl_template'],dict(form,template='studio'))
        self.assertEqual(n.sites_load()[d]['template'],'soon')

    def test_nested_site_files_block_stale_delete(self):
        d = 'example.org'
        n.sites_save({d:dict(template='blog')})
        root = Path(n.write_site(d,'blog'))
        (root/'assets').mkdir()
        (root/'assets'/'loop').symlink_to(root)
        for file in (root/'extra.txt',root/'assets'/'style.css'):
            file.write_text('v1')
            old = dict(domain=d,revision=n._site_revision(d,n.sites_load()[d]))
            file.write_text('v2 updated')
            self.assertRaises(n.ApiError,n.ACTIONS['ssl_delete'],old)
            self.assertEqual(file.read_text(),'v2 updated')
        n.ACTIONS['ssl_delete'](dict(domain=d,revision=n._site_revision(d,n.sites_load()[d])))
        self.assertFalse(root.exists())

    def test_full_backup_waits_for_move(self):
        self.interrupt_move()
        n.a_create(dict(self.request,port=3082,services=[dict(port=9200,type='tcp')]))
        self.assertRaises(n.ApiError, n.a_backup_create, {})
        self.assertFalse(n.a_backup_list({})['items'])
        self.assertEqual(len(n.make_backup(selected={'iran3082'})[1]['tunnels']), 1)
        n._recover_move()
        archive = n.a_backup_create({})
        manifest, _ = n.read_backup(Path(n.bk_path(archive['name'])).read_bytes())
        self.assertEqual({t['name'] for t in manifest['tunnels']}, {'iran3080','iran3082'})

    def test_backup_delete_reused_filename(self):
        self.create()
        with patch.object(n.time, 'strftime', return_value='20261214-160000'):
            n.a_backup_create({})
            old = n.a_backup_list({})['items'][0]
            n.a_backup_delete(old)
            n.a_update(dict(self.request,name=self.name,heartbeat=55))
            n.a_backup_create({})
        fresh = n.a_backup_list({})['items'][0]
        self.assertEqual(old['name'], fresh['name'])
        self.assertRaises(n.ApiError, n.a_backup_delete, old)
        self.assertRaises(n.ApiError, n.a_backup_delete, dict(name=old['name']))
        n.a_backup_delete(fresh)
        self.assertFalse(n.a_backup_list({})['items'])

    def test_site_delete_stale_template(self):
        d = 'example.org'
        n.sites_save({d:dict(template='blog',https_port=443)})
        folder = Path(n.write_site(d,'blog'))
        with patch.object(n,'LE_DIR',str(self.root/'le')):
            old = n._site_items()[0]
            n.a_ssl_template(dict(domain=d,template='soon',revision=old['revision']))
            self.assertRaises(n.ApiError,n.a_ssl_delete,dict(domain=d,revision=old['revision']))
            self.assertRaises(n.ApiError,n.a_ssl_delete,dict(domain=d))
            self.assertTrue(folder.exists())
            self.assertEqual(n.sites_load()[d]['template'],'soon')
            n.a_ssl_delete(dict(domain=d,revision=n._site_items()[0]['revision']))
            self.assertFalse(folder.exists())

    def test_tunnel_delete_after_cron_change(self):
        self.create()
        old = n.a_get(dict(name=self.name))
        n.ACTIONS['cron'](dict(old,schedule='1h'))
        self.assertRaises(n.ApiError,n.ACTIONS['delete'],old)
        self.assertRaises(n.ApiError,n.ACTIONS['delete'],dict(name=self.name,revision=old['revision']))
        self.assertEqual(n.restart_cron_get(self.name),'1h')
        n.ACTIONS['delete'](n.a_get(dict(name=self.name)))
        self.assertNotIn(self.name,n.list_names())

    def interrupt_move(self):
        self.create()
        with patch.object(n, 'a_create', side_effect=SystemExit):
            self.assertRaises(SystemExit, self.move)
        self.assertEqual(n.list_names(), [])
        self.assertTrue(n._pending_move())

    def test_move_gap_reserves_ports(self):
        self.interrupt_move()
        self.assertRaises(n.ApiError, n.a_create, dict(self.request, port=3082))
        self.assertRaises(n.ApiError, n._check_panel_port, 9080)
        self.assertRaises(n.ApiError, n._check_site_port, 9080, 'example.org', 'https')
        self.assertIn((9080, 'tcp'), n._restore_reservations([]))
        n.a_create(dict(self.request, port=3082, services=[dict(port=9200, type='tcp')]))
        n._recover_move()
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertFalse(n._move_ports())

    def test_move_gap_protects_core(self):
        self.interrupt_move()
        self.assertRaises(n.ApiError, n.a_core_remove, dict(engine='backhaul'))
        self.assertTrue(Path(n.BH_BIN).exists())
        n._recover_move()
        self.assertTrue(self.file.exists())

    def test_client_delete_requires_current_list(self):
        self.client_setup()
        old = n.a_cl_list({})['items'][0]
        n.a_cl_save(dict(n.a_cl_get(dict(name='demo')), edit=True, ports='8081'))
        for request in [old, dict(name='demo')]:
            self.assertRaises(n.ApiError, n.ACTIONS['cl_delete'], request)
        self.assertEqual(n.cl_load('demo')['ports'][0]['port'], 8081)
        n.ACTIONS['cl_delete'](n.a_cl_list({})['items'][0])
        self.assertFalse(Path(n.cl_path('demo','client.json')).exists())

    def test_cron_stale_form(self):
        self.create()
        form = dict(name=self.name, revision=n.a_get(dict(name=self.name))['revision'],
                    previous='', schedule='1h')
        n.ACTIONS['cron'](form)
        self.assertRaises(n.ApiError, n.ACTIONS['cron'], dict(form, schedule=''))
        self.assertEqual(n.restart_cron_get(self.name), '1h')
        n.ACTIONS['cron'](dict(form, previous='1h', schedule=''))
        self.assertEqual(n.restart_cron_get(self.name), '')

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.jobs = ['# other application', '10 2 * * * /other']
        self.calls = []
        self.units = {}
        self.reject = lambda cmd: False
        self.name = 'iran3080'
        self.unit = 'backhaul-iran3080.service'
        self.new = 'backhaul-iran3081.service'
        self.request = dict(role='iran', engine='backhaul', mode='direct', port=3080,
                            token='test_config', services=[dict(port=9080, type='tcp')])
        paths = {k: str(self.root / k) for k in (
            'CORE_DIR', 'BH_DIR', 'SERVICE_DIR', 'BACKUP_DIR', 'CLIENT_DIR', 'NGINX_DIR',
            'SITES_FILE', 'WWW_DIR', 'TRAFFIC_FILE', 'SYSCTL_FILE', 'LIMITS_FILE', 'BH_BIN')}
        engines = {k: dict(v, dir=str(self.root/k)) for k, v in n.GEN.items()}
        for ctx in (patch.multiple(n, **paths, GEN=engines, TRAFFIC=copy.deepcopy(n.TRAFFIC), TRAFFIC_READY=n.threading.Event(), TRAFFIC_DIRTY=n.threading.Event(),
                                   run=Mock(side_effect=self.command), gre_down_all=Mock(),
                                   listening=lambda *a: set(), cron_lines=Mock(side_effect=lambda: self.jobs.copy()),
                                   cron_set=Mock(side_effect=self.save_jobs)),
                    patch.object(n.subprocess, 'run', side_effect=AssertionError('unexpected process'))):
            ctx.start()
            self.addCleanup(ctx.stop)
        Path(n.BH_BIN).touch(mode=0o700)

    def save_jobs(self, lines):
        self.jobs = lines.copy()

    def command(self, cmd, **kwargs):
        self.calls.append(cmd)
        if self.reject(cmd):
            return 1, ''
        if cmd[0] != 'systemctl':
            return 0, ''
        op = cmd[1]
        if op == 'show':
            def show(u):
                enabled, active = self.units.get(u, ('disabled', 'inactive'))
                return 'Id=%s\nUnitFileState=%s\nActiveState=%s\n' % (u, enabled, active)
            return 0, '\n'.join(show(u) for u in cmd[4:])
        if op == 'daemon-reload':
            return 0, ''
        u = cmd[-1]
        enabled, active = self.units.get(u, ('disabled', 'inactive'))
        if op == 'is-active':
            return (0 if active == 'active' else 3), active
        if op in ('enable', 'disable'):
            enabled = op + 'd'
        if op in ('start', 'restart'):
            active = 'active'
        if op == 'stop' or '--now' in cmd:
            active = 'inactive'
        self.units[u] = enabled, active
        return 0, ''

    def create(self):
        n.a_create(self.request)
        self.file = Path(n.p_toml(self.name))
        self.original = self.file.read_bytes()
        self.assertEqual(self.units[self.unit], ('enabled', 'active'))

    def move(self):
        return n.a_update(dict(self.request, name=self.name, port=3081))

    def test_move(self):
        self.create()
        n.restart_cron_set(self.name, '1h')
        self.assertEqual(self.move()['name'], 'iran3081')
        self.assertEqual(n.restart_cron_get('iran3081'), '1h')
        self.assertFalse(self.file.exists())
        self.assertEqual(self.jobs[1], '10 2 * * * /other')

    def test_cron_write_failure(self):
        self.create()
        n.cron_set.side_effect = n.ApiError('disk error')
        with self.assertRaises(n.ApiError):
            self.move()
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertEqual(self.units[self.unit], ('enabled', 'active'))

    def test_bad_cron_read_prevents_delete(self):
        self.create()
        n.cron_lines.side_effect = n.ApiError('read error')
        self.calls.clear()
        with self.assertRaises(n.ApiError):
            n.a_delete({'name': self.name})
        self.assertFalse(self.calls)
        self.assertTrue(self.file.exists())

    def test_crontab_diagnostics(self):
        for rc, stdout, stderr, expected in [(1,b'',b'no crontab for root\n',''),
                                             (0,b'# schedule\n',b'warning','# schedule\n'),
                                             (1,b'',b'read failed',None), (2,b'',b'',None)]:
            n.subprocess.run.side_effect = None
            n.subprocess.run.return_value = subprocess.CompletedProcess([],rc,stdout,stderr)
            if expected is None:
                self.assertRaises(n.ApiError,n.cron_get)
            else:
                self.assertEqual(n.cron_get(),expected)

    def test_move_failure_active_disabled(self):
        self.create()
        self.units[self.unit] = ('disabled','active')
        self.reject = lambda c: c[1] == 'start' and c[-1] == self.new
        self.assertRaises(n.ApiError, self.move)
        self.assertEqual(self.units[self.unit], ('disabled','active'))
        self.assertEqual(n.list_names(), [self.name])
        self.assertEqual(self.file.read_bytes(),self.original)

    def test_move_failure_inactive_enabled(self):
        self.create()
        self.units[self.unit] = ('enabled','inactive')
        self.reject = lambda c: c[1] == 'enable' and c[-1] == self.new
        self.assertRaises(n.ApiError, self.move)
        self.assertEqual(self.units[self.unit], ('enabled','inactive'))

    def test_schedule_transfer_failure(self):
        self.create()
        n.restart_cron_set(self.name, '2h')
        with patch.object(n,'restart_cron_set',side_effect=n.ApiError('failed')):
            self.assertRaises(n.ApiError, self.move)
        self.assertEqual(n.restart_cron_get(self.name),'2h')
        self.assertEqual(n.list_names(), [self.name])

    def test_incomplete_rollback_report(self):
        self.create()
        self.reject = lambda c: c[1] == 'start'
        with self.assertRaisesRegex(n.ApiError,'بازگردانی ناقص'):
            self.move()

    def test_disable_failure(self):
        self.create()
        self.reject = lambda c: c[1] == 'disable'
        self.assertRaises(n.ApiError,n.a_delete,dict(name=self.name))
        self.assertEqual(self.file.read_bytes(),self.original)

    def test_invalid_edit_does_not_restart(self):
        self.create()
        self.calls.clear()
        self.assertRaises(n.ApiError, n.a_update, dict(self.request, name=self.name, services=[]))
        self.assertTrue(all(c[1]=='show' for c in self.calls))

    def test_raw_save_restart_error_no_output(self):
        self.create()
        self.reject = lambda c: c[1]=='restart'
        self.assertRaises(n.ApiError,n.a_raw_save,dict(name=self.name,text='[server]\n'))
        self.assertEqual(self.file.read_bytes(),self.original)

    def test_empty_config_aborts_backup(self):
        self.create()
        self.file.write_bytes(b'')
        self.assertRaises(n.ApiError,n.a_backup_create,{})
        self.assertFalse(Path(n.BACKUP_DIR).exists())

    def test_failed_snapshot_aborts_restore(self):
        self.create()
        data,_=n.make_backup()
        self.calls.clear()
        with patch.object(n, '_bk_store', side_effect=OSError('disk full')):
            self.assertRaises(OSError, n.restore_backup, data, {})
        self.assertTrue(all(c[1] == 'show' for c in self.calls))
        self.assertEqual(self.file.read_bytes(), self.original)

    def test_repair_from_backup(self):
        self.create()
        data, _ = n.make_backup()
        self.file.write_bytes(b'')
        result = n.restore_backup(data, {})
        self.assertEqual(result['restored'], [self.name], result)
        self.assertEqual(self.file.read_bytes(), self.original)
        with n.tarfile.open(n.bk_path(result['snapshot'])) as archive:
            self.assertIn('recovery/iran3080/iran3080.toml', archive.getnames())

    def test_unrelated_bad_file_does_not_block_repair(self):
        self.create()
        data, _ = n.make_backup()
        n.a_create(dict(self.request,port=3081,services=[dict(port=9081,type='tcp')]))
        other = Path(n.p_toml('iran3081'))
        other.write_bytes(b'')
        self.assertEqual(n.restore_backup(data, {'only':[self.name]})['restored'], [self.name])
        self.assertEqual(other.read_bytes(), b'')

    def test_restore_start_failed(self):
        self.create()
        data,_=n.make_backup()
        self.file.write_bytes(self.original+b'\n# newer')
        self.reject = lambda c: c[1]=='start' and self.file.read_bytes()==self.original
        result=n.restore_backup(data,{})
        self.assertEqual(result['restored'],[])
        self.assertEqual(result['failed'],[self.name])
        self.assertEqual(self.file.read_bytes(),self.original+b'\n# newer')
        self.assertEqual(self.units[self.unit],('enabled','active'))

    def test_restore_ok(self):
        self.create()
        data,_=n.make_backup()
        n.a_delete(dict(name=self.name))
        result=n.restore_backup(data,{})
        self.assertEqual(result['restored'],[self.name],result)
        self.assertEqual(self.file.read_bytes(),self.original)

    def xray(self):
        path = Path(n.gen_bin('xray'))
        path.parent.mkdir(exist_ok=True)
        path.touch(mode=0o700)
        params = dict(self.request, engine='xray', remote_host='example.org')
        n.a_create(params)
        return Path(n.p_toml(self.name))

    def test_custom_edited_config_is_archived(self):
        raw = self.xray()
        default = raw.read_bytes()
        doc = json.loads(default)
        doc['log']['loglevel'] = 'debug'
        raw.write_text(json.dumps(doc))
        data, _ = n.make_backup()
        self.assertEqual(n.read_backup(data)[1]['tunnels/iran3080.raw'], raw.read_bytes())
        n.a_delete(dict(name=self.name))
        self.assertEqual(n.restore_backup(data, {})['restored'], [self.name])
        self.assertEqual(json.loads(n.a_raw_get({'name': self.name})['pending']), doc)
        self.assertEqual(raw.read_bytes(), default)
        self.calls.clear()
        with self.assertRaisesRegex(n.ApiError, 'معلق'):
            n.a_update(dict(name=self.name, services=[dict(port=9090, type='tcp')]))
        self.assertFalse(self.calls)
        self.assertEqual(n.load_tunnel(self.name)['services'][0]['port'], 9080)
        n.a_raw_save(dict(name=self.name, text=json.dumps(doc)))
        self.assertFalse(n.a_raw_get({'name': self.name})['pending'])

    def test_manual_bh_form_edit(self):
        self.create()
        raw = self.original.decode().replace('log_level = "info"', 'log_level = "debug"')
        n.a_raw_save(dict(name=self.name, text=raw))
        n.a_update(dict(n.load_tunnel(self.name), heartbeat=50))
        self.assertIn('log_level = "debug"', self.file.read_text())
        self.assertEqual(n.load_tunnel(self.name)['heartbeat'], 50)
        self.assertEqual(Path(str(self.file) + '.bak').read_text(), raw)

    def test_xray_migration(self):
        path = self.xray()
        modern = path.read_bytes()
        legacy = b'{"reverse":{"portals":[]}}'
        path.write_bytes(legacy)
        unit = n.svc(self.name)
        with patch.object(n, 'xray_version', return_value=(26, 1)), patch.object(n.sys, 'stderr', n.io.StringIO()) as log:
            self.reject = lambda c: c[1] == 'restart'
            n.migrate_xray_reverse()
            self.assertEqual(path.read_bytes(), legacy)
            self.assertEqual(self.units[unit], ('enabled', 'active'))
            self.assertNotIn('migrated Xray', log.getvalue())
            self.reject = lambda c: False
            n.migrate_xray_reverse()
            self.assertEqual(path.read_bytes(), modern)
            self.assertEqual(Path(str(path) + '.bak').read_bytes(), legacy)

    def test_multifile_core_rollback(self):
        paths = [Path(n.gen_bin('frp', w)) for w in n.GEN['frp']['bins']]
        paths[0].parent.mkdir()
        buf = n.io.BytesIO()
        with n.zipfile.ZipFile(buf, 'w') as archive:
            for path in paths:
                path.write_bytes(b'old')
                archive.writestr(path.name, b'\x7fELFtest')
        replace = n.os.replace

        def fail_second(src, dst):
            if str(dst) == str(paths[1]):
                raise OSError('disk')
            replace(src, dst)

        with patch.object(n.os, 'replace', side_effect=fail_second):
            self.assertRaises(n.ApiError, n.install_gen_bytes, 'frp', buf.getvalue())
        self.assertEqual([p.read_bytes() for p in paths], [b'old', b'old'])
        n.install_gen_bytes('frp', buf.getvalue())
        self.assertTrue(all(p.read_bytes() == b'\x7fELFtest' for p in paths))

    def test_incomplete_core_remove(self):
        directory = Path(n.GEN['frp']['dir'])
        directory.mkdir()
        (directory/'frps').mkdir()
        (directory/'frpc').touch()
        with self.assertRaisesRegex(n.ApiError, 'frps'):
            n.a_core_remove(dict(engine='frp'))

    def test_site_rollback(self):
        p = dict(domain='site.example.org', ip='192.0.2.1', https_port=443)
        with patch.multiple(n, ssl_deps=lambda: dict(nginx=True, certbot=True),
                            cert_info=lambda d: dict(exists=True), resolve_ipv4=lambda d: p['ip']):
            n.a_ssl_issue(p)
            files = [Path(n.NGINX_DIR)/'netifay-site.example.org.conf',
                     Path(n.WWW_DIR)/p['domain']/'index.html', Path(n.SITES_FILE)]
            before = [f.read_bytes() for f in files]
            for op in ('reload-or-restart', 'certonly'):
                self.reject = lambda c: c[1] == op
                self.assertRaises(n.ApiError, n.a_ssl_issue, dict(p, https_port=8443, template='soon'))
                self.assertEqual([f.read_bytes() for f in files], before)
            self.reject = lambda c: False
            with patch.object(n, 'sites_save', side_effect=OSError('disk')):
                self.assertRaises(OSError, n.a_ssl_issue, dict(p, https_port=8443))
            self.assertEqual([f.read_bytes() for f in files], before)

    def test_unreadable_sites(self):
        path = Path(n.SITES_FILE)
        for raw in ('{"site":', '[]', '{"bad":null}', ''):
            path.write_text(raw)
            self.assertRaises(n.ApiError, n.a_ssl_delete, dict(domain='test.example.org'))
            self.assertEqual(path.read_text(), raw)
        self.assertFalse(self.calls)

    def test_bad_rows_do_not_hide_good_tunnels(self):
        self.create()
        other = Path(n.p_meta('iran3082', 'xray'))
        other.parent.mkdir()
        other.write_text('[]')
        Path(n.p_toml('iran3081', 'backhaul')).write_bytes(
            self.original.replace(b'heartbeat = 40', b'heartbeat = "40s"'))
        with patch.object(n, 'system_info', return_value={}):
            rows = n.a_list({})['tunnels']
        self.assertEqual([bool(t.get('error')) for t in rows], [False, True, True])
        other.write_text('{}')
        self.assertRaises(n.ApiError, n.load_tunnel, 'iran3082')

    def test_bad_backup_preview(self):
        self.create()
        # Simulate an archive produced by an older panel, without bypassing the reader.
        bad = self.original.replace(b'heartbeat = 40', b'heartbeat = "40s"')
        self.file.write_bytes(bad)
        self.assertRaises(n.ApiError, n.a_backup_create, {})
        self.file.write_bytes(self.original)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as archive:
            manifest = dict(type='netifay-backup', tunnels=[dict(name=self.name, engine='backhaul')])
            for path, contents in [('manifest.json', json.dumps(manifest).encode()),
                                   ('tunnels/iran3080.toml', bad)]:
                item = tarfile.TarInfo(path)
                item.size = len(contents)
                archive.addfile(item, io.BytesIO(contents))
        data = buf.getvalue()
        self.calls.clear()
        self.assertEqual(n._bk_info(data)['tunnels'][0]['status'], 'bad')
        self.assertRaises(n.ApiError, n.restore_backup, data, {})
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertFalse(self.calls)

    def test_bad_generated_backup_preview(self):
        with patch.object(n, 'core_ok', return_value=True):
            for bad in ([], {}, dict(self.request, pool='invalid')):
                item = {'name': self.name, 'engine': 'frp'}
                files = {'tunnels/iran3080.meta.json': json.dumps(bad).encode()}
                self.assertEqual(n.plan_restore({'tunnels': [item]}, files)[0]['status'], 'bad')

    def test_manual_cron_blocks_backup(self):
        self.create()
        self.jobs.append('5 4 * * 2 /example #' + self.unit)
        self.assertRaisesRegex(n.ApiError, self.name, n.a_backup_create, {})
        self.assertFalse(Path(n.BACKUP_DIR).exists())

    def test_addon_preview(self):
        for eng in ('backhaul', 'rathole', 'frp', 'hysteria'):
            with self.subTest(engine=eng), patch.object(n, 'core_ok', return_value=True):
                item = {'name': self.name, 'engine': eng}
                if eng in n.GEN:
                    meta = dict(self.request, engine=eng, mode='gre', link='awg', gre_ip='10.1.0.1',
                                local_domain='l.example.org', remote_domain='r.example.org',
                                remote_host='example.org')
                    if eng == 'hysteria':
                        meta.update(mode='direct', link='gre', fec='low')
                    files = {'tunnels/iran3080.meta.json': json.dumps(meta).encode()}
                else:
                    files = {'tunnels/iran3080.toml': b'# panel-link: gre\n[server]\nbind_addr = "10.1.0.1:3080"\n',
                             'tunnels/gre-iran3080.sh': b'MODE="awg"\nLOCAL_DOMAIN="l.example.org"\n'
                             b'REMOTE_DOMAIN="r.example.org"\nGRE_LOCAL_IP="10.1.0.1"\nMTU="1380"\n'}
                result = n.plan_restore({'tunnels': [item]}, files)[0]
                self.assertEqual(result['status'], 'bad')
                self.assertIn('UDPspeeder' if eng == 'hysteria' else 'AmneziaWG', result['msg'])

    def test_restore_busy_ports(self):
        self.create()
        data, _ = n.make_backup()
        with patch.object(n, 'listening', return_value={9080}):
            self.assertEqual(n._bk_info(data)['tunnels'][0]['status'], 'replace')
            self.assertEqual(n.restore_backup(data, {})['failed'], [self.name])
            self.assertEqual(self.units[self.unit], ('enabled', 'active'))
            n.a_delete(dict(name=self.name))
            self.assertEqual(n._bk_info(data)['tunnels'][0]['status'], 'bad')
            self.assertRaises(n.ApiError, n.restore_backup, data, {})
        self.assertFalse(self.file.exists())

    def test_restore_exempts_old_listener_until_stopped(self):
        self.create()
        data, _ = n.make_backup()
        with patch.object(n, 'listening', side_effect=lambda proto:
                          {9080} if self.units[self.unit][1] == 'active' else set()):
            self.assertEqual(n.restore_backup(data, {})['restored'], [self.name])

    def test_reject_low_port_before_stop(self):
        self.create()
        self.calls.clear()
        self.assertRaises(n.ApiError, n.a_update, dict(self.request, name=self.name, port=20))
        self.assertFalse(self.calls)
        self.assertEqual(self.file.read_bytes(), self.original)

    def test_client_action_restores_flags(self):
        unit = n.cl_unit('demo')
        with patch.object(n, 'cl_load', return_value={'type': 'v2ray'}):
            for op, state in [('stop', ('enabled', 'active')), ('start', ('disabled', 'inactive')),
                              ('restart', ('disabled', 'active'))]:
                self.units[unit] = state
                self.reject = lambda c: c[1] == op
                self.assertRaises(n.ApiError, n.a_cl_action, dict(name='demo', op=op))
                self.assertEqual(self.units[unit], state)

    def test_no_physical_sample(self):
        for tm, counters in [(100, {'eth0': (5000, 3000), '*': (5000, 3000)}),
                             (110, {'lo': (10, 20), '*': (0, 0)}),
                             (120, {'eth0': (5100, 3100), '*': (5100, 3100)})]:
            n.traffic_tick(tm, '', counters, 5)
        self.assertEqual(n.TRAFFIC['total'], [100, 100])

    def test_cron_cleanup_failure_restores_schedule(self):
        self.create()
        n.restart_cron_set(self.name, '1h')
        with patch.object(n.os, 'remove', side_effect=PermissionError('disk')):
            self.assertRaises(n.ApiError, n.a_cron, dict(name=self.name, schedule=''))
        self.assertEqual(n.restart_cron_get(self.name), '1h')
        self.assertTrue(Path(n.p_reset(self.name)).is_file())

    def test_backup_2500(self):
        names=['iran%d'%i for i in range(1000,3500)]
        def fixture(path, *args):
            if path.endswith('.toml'):
                return '[server]\nbind_addr = "10.1.0.1:%s"\n' % Path(path).stem[4:]
            return 'LOCAL_DOMAIN="l.example.org"\nREMOTE_DOMAIN="r.example.org"\nGRE_LOCAL_IP="10.1.0.1"\n'
        with patch.object(n,'list_names',return_value=names), patch.object(n,'engine_of',return_value='rathole'), patch.object(n,'read_file',side_effect=fixture):
            data,_=n.make_backup()
            self.assertEqual(len(n.read_backup(data)[1]),5001)
            with patch.object(n,'BK_MAX_MEMBERS',2):
                self.assertRaises(n.ApiError,n.make_backup)
                self.assertRaises(n.ApiError,n.read_backup,data)

    def test_bad_traffic(self):
        for last,total in [({'eth0':None},[0,0]),({},['x',0])]:
            path=Path(n.TRAFFIC_FILE)
            path.write_text(json.dumps(dict(last=last,total=total,slots={})))
            n.traffic_load()
            self.assertFalse(path.exists())
        self.assertEqual(len(list(self.root.glob('TRAFFIC_FILE.bad*'))),2)
        n.traffic_tick(1000,'eth0',{'eth0':(1,2)},100)
        n.traffic_tick(1010,'eth0',{'eth0':(11,22)},100)
        self.assertEqual(n.TRAFFIC['total'],[10,20])

    def test_poll_batch(self):
        self.create()
        self.calls.clear()
        n.cron_lines.reset_mock()
        with patch.object(n,'system_info',return_value={}):
            self.assertEqual(n.a_list({})['tunnels'][0]['state']['active'],'active')
        n.cron_lines.assert_called_once()
        self.calls.clear()
        self.assertEqual(len(n.unit_states(['u%d.service'%k for k in range(201)])),201)
        self.assertEqual(len(self.calls),3)

    def test_client_stop_failure(self):
        path=self.root/'CLIENT_DIR'/'demo'
        path.mkdir(parents=True)
        self.reject=lambda c: c[1] in ('disable','enable')
        with patch.object(n,'cl_load',return_value={'type':'wireguard'}):
            self.assertRaises(n.ApiError,n.a_cl_delete,dict(name='demo',revision=n._client_revision('demo')))
            self.assertTrue(path.exists())
            self.assertRaises(n.ApiError,n.a_cl_action,dict(name='demo',op='start'))

    def test_cert_delete_failed(self):
        path=Path(n.NGINX_DIR)/'netifay-example.org.conf'
        path.parent.mkdir()
        path.write_text('original')
        self.reject=lambda c: c[0]=='certbot'
        with patch.object(n.shutil,'which',return_value='test'):
            self.assertRaises(n.ApiError,n.a_ssl_delete,dict(domain='example.org',cert=True,revision=n._site_revision('example.org',{})))
        self.assertEqual(path.read_text(),'original')

    def test_unreadable_directory(self):
        self.create()
        with patch.object(n.os,'listdir',side_effect=PermissionError()):
            self.assertRaises(n.ApiError,n.make_backup)

    def test_failed_cron_removal_preserves_script(self):
        self.create()
        n.restart_cron_set(self.name,'1h')
        n.cron_set.side_effect=n.ApiError('disk error')
        self.assertRaises(n.ApiError,n.restart_cron_set,self.name,'')
        self.assertTrue(Path(n.p_reset(self.name)).is_file())
        self.assertEqual(n.restart_cron_get(self.name),'1h')

    def test_failed_file_replacement(self):
        self.create()
        original=n.os.replace
        def fail_new(src,dst):
            if str(dst).endswith('iran3081.toml'):
                raise OSError('disk error')
            original(src,dst)
        with patch.object(n.os,'replace',side_effect=fail_new):
            self.assertRaises(n.ApiError,self.move)
        self.assertEqual(self.file.read_bytes(),self.original)
        self.assertEqual(self.units[self.unit],('enabled','active'))

    def test_edit_backhaul(self):
        self.create()
        n.a_update(dict(self.request,name=self.name,heartbeat=55))
        self.assertEqual(n.load_tunnel(self.name)['heartbeat'],55)

    def test_valid_history(self):
        history=dict(last={'eth0':[20,30]},slots={'0':[5,10]},total=[5,10],boot=100,t=500)
        Path(n.TRAFFIC_FILE).write_text(json.dumps(history))
        n.traffic_load()
        n.traffic_tick(510,'eth0',{'eth0':(30,40)},100)
        self.assertEqual(n.TRAFFIC['total'],[15,20])

    def test_move_retains_raw_and_bak(self):
        self.create()
        raw = self.original.decode().replace('log_level = "info"', 'log_level = "debug"')
        self.assertIn('debug', raw)
        n.a_raw_save(dict(name=self.name, text=raw))
        self.move()
        dest = Path(n.p_toml('iran3081'))
        self.assertIn('debug', dest.read_text())
        self.assertIn(':3081', dest.read_text())
        self.assertEqual(Path(str(dest)+'.bak').read_bytes(), self.original)

    def test_json_merge(self):
        original = '{"log":{"level":"info"},"port":3080}'
        merged = n._merge_config(original, original.replace('info','debug'),
                                 original.replace('3080','3081'), 'xray')
        self.assertEqual(json.loads(merged), {'log':{'level':'debug'}, 'port':3081})
        self.assertRaises(n.ApiError, n._merge_config, original, original.replace('3080','3082'),
                          original.replace('3080','3081'), 'xray')

    def test_update_backup_failure(self):
        app = self.root/'netifay.py'
        app.write_text('old')
        menu = self.root/'install.sh'
        menu.write_text('previous')
        with patch.object(n.sys, 'argv', [str(app)]), patch.object(n, 'restart_panel_later') as restart, \
                patch.object(n, '_write_bytes', side_effect=OSError('disk full')):
            self.assertRaises(OSError, n._install_self, 'new', 'new menu')
            restart.assert_not_called()
        self.assertEqual(app.read_text(), 'old')
        self.assertEqual(menu.read_text(), 'previous')

    def test_update_reverts_menu(self):
        app = self.root/'netifay.py'
        menu = self.root/'install.sh'
        app.write_text('old')
        menu.write_text('previous')
        write = n.write_file
        def fail_target(path, *args):
            if path == str(app):
                raise OSError('write failed')
            write(path,*args)
        with patch.object(n.sys,'argv',[str(app)]), patch.object(n,'write_file',side_effect=fail_target):
            self.assertRaises(OSError,n._install_self,Path(n.__file__).read_text(),'menu')
        self.assertEqual(app.read_text(),'old')
        self.assertEqual(menu.read_text(),'previous')

    def test_invalid_settings_preserved(self):
        path = self.root/'settings.json'
        with patch.object(n,'PANEL_CONF',str(path)), patch.object(n.sys,'argv',['netifay.py','--repo','owner/repo']):
            for raw in ('', '{"port":', '[]'):
                path.write_text(raw)
                self.assertRaises(SystemExit, n.main)
                self.assertEqual(path.read_text(), raw)

    def test_move_double_failure(self):
        self.create()
        self.reject = lambda c: c[1] in ('start','disable') and c[-1] == self.new
        self.assertRaises(n.ApiError, self.move)
        self.assertEqual(n.list_names(), [self.name])
        self.assertEqual(self.units[self.unit], ('enabled','active'))
        self.assertEqual(self.file.read_bytes(), self.original)

    def test_preserve_all_four_states(self):
        for boot in ('enabled','disabled'):
            for runtime in ('inactive','active'):
                with self.subTest(boot=boot,runtime=runtime):
                    self.create()
                    self.units[self.unit] = (boot,runtime)
                    data,_ = n.make_backup()
                    self.calls.clear()
                    self.move()
                    self.assertEqual(self.units.get(self.new, ('disabled','inactive')), (boot,runtime))
                    if runtime == 'inactive':
                        self.assertNotIn(['systemctl','start', self.new],self.calls)
                    n.a_delete({'name':'iran3081'})
                    self.units.pop(self.unit,None)
                    result = n.restore_backup(data,{})
                    self.assertEqual(result['restored'],[self.name],result)
                    self.assertEqual(self.units[self.unit],(boot,runtime))
                    n.a_delete({'name':self.name})

    def test_client_rollback(self):
        Path(n.gen_bin('xray')).parent.mkdir()
        Path(n.gen_bin('xray')).touch(mode=0o700)
        p = dict(name='demo',type='v2ray',config='example',dest='192.0.2.1',ports='8080')
        with patch.object(n,'parse_share_link',return_value=({},{})),patch.object(n,'gen_cl_xray',return_value='{}'):
            n.a_cl_save(p)
            snapshot = n._capture_files(n._client_files('demo'))
            self.reject = lambda c: c[1]=='restart'
            self.assertRaises(n.ApiError,n.a_cl_save,dict(p,edit=True,ports='8081'))
            self.assertEqual(snapshot,n._capture_files(n._client_files('demo')))
            self.assertEqual(self.units[n.cl_unit('demo')],('enabled','active'))
            self.reject = lambda c: c[1]=='daemon-reload'
            self.assertRaises(n.ApiError,n.a_cl_delete,dict(name='demo',revision=n._client_revision('demo')))
            self.assertEqual(snapshot,n._capture_files(n._client_files('demo')))
            self.assertEqual(self.units[n.cl_unit('demo')],('enabled','active'))

    def test_panel_settings_write_failure(self):
        original = {'port':8800,'base':'original'}
        with patch.multiple(n,CONF=original.copy(),save_conf=Mock(side_effect=OSError('disk full')),
                            restart_panel_later=Mock()):
            self.assertRaises(OSError,n.a_panel_settings,dict(port=8801,base='new'))
            self.assertEqual(n.CONF,original)
            n.restart_panel_later.assert_not_called()

    def test_panel_reload_failure(self):
        original = dict(port=8800,base='old',panel_cert={'domain':'test.example.org','method':'http'})
        with patch.multiple(n,CONF=original.copy(),PANEL_CONF=str(self.root/'c.json'),restart_panel_later=Mock()):
            f = Path(n.NGINX_DIR,n.PANEL_NGINX)
            f.parent.mkdir()
            f.write_text('old')
            self.reject=lambda c:c[1]=='reload'
            self.assertRaises(n.ApiError,n.a_panel_settings,dict(port=8801,base='new'))
            self.assertEqual(f.read_text(),'old')
            self.assertEqual(n.CONF, original)
            n.restart_panel_later.assert_not_called()

    def test_missing_counter_sample(self):
        n.traffic_tick(1000,'eth0',{'eth0':(5000,6000),'*':(5000,6000)},100)
        n.traffic_tick(1010,'eth0',{'*':(0,0)},100)
        n.traffic_tick(1020,'eth0',{'eth0':(5200,6200),'*':(5200,6200)},100)
        self.assertEqual(n.TRAFFIC['total'],[200,200])

    def test_restart_failure_with_no_output(self):
        self.create()
        self.reject=lambda c:c[1]=='try-restart'
        self.assertIn('failed (1)', n.a_restart_all({})['log'][0])

    def test_subnet_overlap_stops_restore_before_changes(self):
        for eng in ('backhaul', 'rathole', 'frp'):
            with self.subTest(engine=eng), patch.multiple(n, CORE_BIN=str(self.root/'core'),
                    resolve_check=Mock(return_value=('192.0.2.1','192.0.2.2')),
                    host_networks=Mock(return_value=[]), core_ok=Mock(return_value=True)):
                Path(n.CORE_BIN).touch(mode=0o700)
                for binary in n.GEN['frp']['bins']:
                    path = Path(n.gen_bin('frp', binary))
                    path.parent.mkdir(exist_ok=True)
                    path.touch(mode=0o700)
                p = dict(self.request, engine=eng, mode='gre', gre_ip='10.1.0.1',
                         local_domain='l.example.org', remote_domain='r.example.org')
                n.a_create(p)
                data, _ = n.make_backup()
                n.a_delete(dict(name=self.name))
                n.a_create(dict(p, port=3082, remote_domain='other.example.org',
                                services=[dict(port=9082, type='tcp')]))
                self.calls.clear()
                self.assertEqual(n._bk_info(data)['tunnels'][0]['status'], 'bad')
                self.assertRaisesRegex(n.ApiError, '10.1.0.0', n.restore_backup, data, {})
                self.assertEqual(n.list_names(), ['iran3082'])
                self.assertFalse(any(c[1] == 'disable' for c in self.calls))
                n.a_delete(dict(name='iran3082'))

    def test_subnet_overlap_in_same_archive(self):
        params = dict(self.request, engine='frp', mode='gre', gre_ip='10.1.0.1',
                      local_domain='l.example.org', remote_domain='r.example.org')
        items = [dict(engine='frp', name='iran3080'), dict(engine='frp', name='iran3081')]
        files = {'tunnels/%s.meta.json' % i['name']: json.dumps(
                 dict(params, remote_domain='peer%d.example.org'%j, services=[dict(port=9080+j, type='tcp')])).encode() for j, i in enumerate(items)}
        with patch.object(n, 'core_ok', return_value=True), patch.object(n, 'resolve_ipv4', return_value=''):
            rows = n.plan_restore(dict(tunnels=items), files)
            self.assertEqual([r['status'] for r in rows], ['ok', 'bad'])
            self.assertIn('10.1.0.0', rows[1]['msg'])

    def panel_fixture(self):
        domain = 'first.example.org'
        ctx = patch.multiple(n, CONF=dict(port=8443, cert='old', key='old',
                             panel_cert=dict(domain=domain, method='http', mode='direct')),
                             TLS_DIR=str(self.root), CF_INI=str(self.root/'cloud.ini'),
                             PANEL_CONF=str(self.root/'panel.json'),
                             ssl_deps=Mock(return_value=dict(certbot=True, nginx=True)),
                             cert_info=Mock(return_value=dict(exists=True)),
                             resolve_ipv4=Mock(return_value='192.0.2.1'),
                             restart_panel_later=Mock(), make_panel_cert=Mock(return_value=('cert', 'key')))
        ctx.start()
        self.addCleanup(ctx.stop)
        f = Path(n.NGINX_DIR, n.PANEL_NGINX)
        f.parent.mkdir()
        f.write_text(n._panel_nginx_conf(domain, 8443))
        n.save_conf()
        return f

    def test_panel_cert_previous_config_survives_failure(self):
        f = self.panel_fixture()
        original = f.read_bytes()
        initial = copy.deepcopy(n.CONF)
        p = dict(domain='next.example.org', ip='192.0.2.1', port=443, method='http')
        with patch.object(n.shutil, 'which', return_value='mock'), patch.object(n.ssl, 'SSLContext'):
            for op in ('-t', 'reload-or-restart', 'certonly', 'save', 'off'):
                with self.subTest(operation=op):
                    self.calls.clear()
                    self.reject = lambda c: c[1] == op and self.calls.count(c) == 1
                    if op in ('save', 'off'):
                        with patch.object(n, 'save_conf', side_effect=OSError('disk')):
                            if op == 'off':
                                self.assertRaises(OSError, n.a_https, dict(on=False))
                            else:
                                self.assertRaises(OSError, n.a_panel_cert, p)
                    else:
                        self.assertRaises(n.ApiError, n.a_panel_cert, p)
                    self.assertEqual(initial, n.CONF)
                    self.assertEqual(initial, json.loads(Path(n.PANEL_CONF).read_text()))
                    self.assertEqual(original, f.read_bytes())
                    self.assertIn(['systemctl', 'reload', 'nginx'], self.calls)
                    n.restart_panel_later.assert_not_called()

    def test_panel_cert_delete_failure_reported(self):
        self.panel_fixture()
        self.reject = lambda c: c[0] == 'certbot'
        result = n.a_panel_cert_off(dict(delete_cert=True))
        self.assertIs(result['certificate_deleted'], False)
        self.assertIn('first.example.org', result['warning'])
        self.assertNotIn('panel_cert', n.CONF)
        self.assertTrue(result['https'])

    def test_site_delete_template_and_cert_rollback(self):
        d = 'example.org'
        n.sites_save({d: dict(template='blog', https_port=443)})
        folder = Path(n.write_site(d, 'blog'))
        (folder/'custom.txt').write_text('custom')
        conf = Path(n.NGINX_DIR, 'netifay-'+d+'.conf')
        conf.parent.mkdir()
        conf.write_text('old')
        def snapshot():
            return n._capture_files([str(conf), n.SITES_FILE] +
                                    [str(f) for f in folder.iterdir() if f.is_file()])
        original = snapshot()
        p = dict(domain=d, template='soon', cert=True, revision=n._site_revision(d,n.sites_load()[d]))
        for action in (n.a_ssl_delete, n.a_ssl_template):
            p['revision'] = n._site_revision(d,n.sites_load()[d])
            with patch.object(n, 'sites_save', side_effect=OSError('disk')):
                self.assertRaises(OSError, action, p)
            self.assertEqual(snapshot(), original)
            self.assertFalse(any(c[0] == 'certbot' for c in self.calls))
        self.reject = lambda c: c[0] == 'certbot'
        p['revision'] = n._site_revision(d,n.sites_load()[d])
        self.assertRaises(n.ApiError, n.a_ssl_delete, p)
        self.assertEqual(snapshot(), original)
        self.reject = lambda c: False
        p['revision'] = n._site_revision(d,n.sites_load()[d])
        n.a_ssl_delete(p)
        self.assertFalse(folder.exists() or conf.exists() or n.sites_load())

    def test_core_timeout_invalid_and_zip_order(self):
        with patch.object(n, 'CORE_BIN', str(self.root / 'rathole')):
            for engine, install, target in [('rathole', n.install_core_bytes, Path(n.CORE_BIN)),
                                            ('backhaul', n.install_bh_bytes, Path(n.BH_BIN))]:
                target.write_bytes(b'old')
                binary = b'\x7fELFfixture'
                for result in ((124,'timeout'), (1,'v1.2.3'), (0,'')):
                    with patch.object(n, 'run', return_value=result):
                        self.assertRaises(n.ApiError, install, binary)
                    self.assertEqual(target.read_bytes(), b'old')
                    self.assertFalse(Path(str(target)+'.new').exists())
                for order in (True, False):
                    files = [(engine+'.txt', b'docs'), (engine+'-other', binary+b'wrong'),
                             ('bin/'+engine, binary)]
                    buf = io.BytesIO()
                    with zipfile.ZipFile(buf, 'w') as archive:
                        for name, content in files if order else reversed(files):
                            archive.writestr(name, content)
                    with patch.object(n, 'run', return_value=(0,'v1.2.3')):
                        self.assertIn('1.2.3', install(buf.getvalue()))
                    self.assertEqual(target.read_bytes(), binary)

    def test_corrupt_client_isolation_and_reservations(self):
        for name, doc in [('a', dict(type='v2ray')), ('b', dict(type='v2ray', name='b', ports=None)),
                          ('c', dict(type='v2ray', name='c', id=3, ports=[dict(port=9090)])),
                          ('d', dict(type='v2ray', ports=[dict(port=9089)]))]:
            f = Path(n.cl_path(name,'client.json'))
            f.parent.mkdir(parents=True)
            f.write_text(json.dumps(doc))
        result = n.a_cl_list({})
        self.assertEqual([r['name'] for r in result['items']], ['c'])
        self.assertEqual(len(result['errors']), 3)
        self.assertEqual(n._client_ports(), {(9090,'tcp'):'c', (9089,'tcp'):'d'})
        self.create()
        f.write_text('invalid')
        self.assertRaisesRegex(n.ApiError, ' d ', n._client_ports)

    def test_move_conflict_before_stop(self):
        self.create()
        self.calls.clear()
        self.assertRaises(n.ApiError, n.a_update, dict(self.request, name=self.name, port=9080))
        with patch.object(n, 'listening', return_value={3081}):
            self.assertRaises(n.ApiError, self.move)
        self.assertFalse(any(c[1] in ('disable', 'stop','start','restart') for c in self.calls))
        self.assertEqual(self.file.read_bytes(), self.original)

    def test_raw_validation_and_damaged_snapshot(self):
        self.create()
        data, _ = n.make_backup()
        bad = self.original.replace(b'heartbeat = 40', b'heartbeat = "40s"')
        self.assertRaises(n.ApiError, n.a_raw_save, dict(name=self.name, text=bad.decode()))
        self.assertEqual(self.file.read_bytes(), self.original)
        self.file.write_bytes(bad)
        result = n.restore_backup(data,{})
        snapshot = Path(n.bk_path(result['snapshot']))
        self.assertEqual(n._bk_info(snapshot.read_bytes())['damaged'], [self.name])
        with tarfile.open(snapshot) as archive:
            self.assertEqual(archive.extractfile('recovery/iran3080/iran3080.toml').read(), bad)
        self.assertEqual(self.file.read_bytes(), self.original)

    def test_port_test_uses_relevant_evidence(self):
        self.create()
        with patch.multiple(n, listening=Mock(return_value={9080}), tcp_probe=Mock(return_value='refused'),
                            e2e_probe=Mock(return_value='noconn'),
                            run=Mock(side_effect=lambda c, **kw: (0,'active') if c[1]=='is-active' else
                                     (0,'established') if c[0]=='ss' else (0,''))):
            self.assertFalse(n.a_port_test(dict(name=self.name))['rows'][0]['ok'])
            n.tcp_probe.return_value = n.e2e_probe.return_value = 'ok'
            for eng in ('dnstt','icmp'):
                t = dict(self.request, name=self.name, engine=eng)
                with patch.object(n, 'load_tunnel', return_value=t):
                    result = n.a_port_test(dict(name=self.name))
                    self.assertIsNone(result['tunnel_conns'])
                    self.assertTrue(result['rows'][0]['ok'])
                    t['role'] = 'kharej'
                    self.assertIsNone(n.a_port_test(dict(name=self.name))['rows'][0]['ok'])

    def test_optimize_command_and_file_failure(self):
        path = self.root/'settings'
        path.write_text(n.OPT_TEXT)
        with patch.multiple(n, SYSCTL_FILE=str(path), sys_read=Mock(return_value='cubic')):
            self.reject = lambda c: c[0]=='sysctl'
            self.assertRaises(n.ApiError, n.a_optimize, {})
            info = n.a_optimize_get({})
            self.assertFalse(info['bbr_available'] or info['applied'])
            self.assertTrue(info['configured'])
            with patch.object(n.os,'remove',side_effect=PermissionError()):
                self.assertRaises(n.ApiError, n.a_optimize, dict(off=True))
                self.assertTrue(path.exists())
            self.reject = lambda c: False
            values = {'/proc/sys/'+k.replace('.','/'):v for k,v in n.SYSCTL_SETTINGS}
            n.sys_read.side_effect = lambda path: values.get(path, 'cubic bbr')
            self.assertFalse(n.a_optimize_get({})['applied'])
            self.assertTrue(n.a_optimize({})['log'])
            n.a_optimize({'off':True})
            self.assertFalse(path.exists())


    def test_snapshot_holds_both_manual_versions(self):
        raw = self.xray()
        clean, _ = n.make_backup()
        edited = json.loads(raw.read_text())
        edited['log']['loglevel'] = 'debug'
        raw.write_text(json.dumps(edited))
        pending = Path(str(raw)+'.pending')
        edited['log']['loglevel'] = 'error'
        pending.write_text(json.dumps(edited))
        first, second = raw.read_bytes(), pending.read_bytes()
        result = n.restore_backup(clean, {})
        snap = Path(n.bk_path(result['snapshot'])).read_bytes()
        files = n.read_backup(snap)[1]
        self.assertEqual(files['tunnels/iran3080.raw'], first)
        self.assertEqual(files['tunnels/iran3080.pending'], second)
        self.assertEqual(n.restore_backup(snap, {})['restored'], [self.name])
        again = n.read_backup(n.make_backup()[0])[1]
        self.assertEqual(again['tunnels/iran3080.pending'], second)
        for text in (first, second):
            self.assertEqual(pending.read_bytes(), text)
            n.a_raw_save(dict(name=self.name, text=text.decode()))
            self.assertEqual(json.loads(raw.read_text()), json.loads(text))
        self.assertFalse(pending.exists())

    def test_unrelated_file_survives_tunnel_changes(self):
        raw = self.xray()
        note = raw.parent/(self.name+'.notes.txt')
        note.write_text('note')
        params = dict(self.request, name=self.name, engine='xray', remote_host='example.org')
        n.a_update(params)
        self.assertEqual(note.read_text(), 'note')
        moved = n.a_update(dict(params, port=3081))
        n.a_delete(dict(name=moved['name']))
        self.assertEqual(note.read_text(), 'note')

    def test_abnormal_exit_keeps_previous_binary(self):
        for engine in ('xray','gost','hysteria'):
            with self.subTest(engine=engine), patch.object(n,'run',return_value=(-11,'')):
                path = Path(n.gen_bin(engine))
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(b'old')
                self.assertRaises(n.ApiError, n.install_gen_bytes, engine, b'\x7fELFfake')
                self.assertEqual(path.read_bytes(), b'old')

    def incomplete_client(self):
        path = Path(n.cl_path('demo','client.json'))
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(dict(id=1,name='demo',type='v2ray',ports=None)))
        return path

    def test_incomplete_client_protects_core(self):
        path = self.incomplete_client()
        binary = Path(n.gen_bin('xray'))
        binary.parent.mkdir(exist_ok=True)
        binary.touch(mode=0o700)
        self.assertRaises(n.ApiError,n.a_core_remove,dict(engine='xray'))
        self.assertTrue(binary.exists())
        path.unlink()
        (path.parent/'xray.json').touch()
        self.assertRaises(n.ApiError,n.a_core_remove,dict(engine='xray'))
        self.assertTrue(binary.exists())

    def test_incomplete_client_keeps_id(self):
        path = self.incomplete_client()
        self.assertEqual(n._cl_free_id('other'),2)
        self.assertRaises(n.ApiError,n._client_ports)
        path.write_text('{}')
        self.assertRaises(n.ApiError,n._cl_free_id,'other')

    def stage_update(self):
        app = self.root/'netifay.py'
        menu = self.root/'install.sh'
        app.write_text('old')
        menu.write_text('before')
        with patch.object(n.sys, 'argv', [str(app)]):
            n._install_self(Path(n.__file__).read_text(), 'after')
            self.assertRaises(n.ApiError, n._install_self, 'another')
        self.assertEqual(self.calls[-1][0], 'systemd-run')
        self.assertEqual(self.calls[-1][-2:], [str(app)+'.bak','--finish-update'])
        return app, menu

    @patch('netifay.time.sleep')
    def test_update_restart_failure(self, sleep):
        app, menu = self.stage_update()
        self.reject = lambda c: c[1]=='restart' and sum(k[1]=='restart' for k in self.calls)==1
        self.assertEqual(n._finish_update(str(app)), 'rolled_back')
        self.assertEqual((app.read_text(),menu.read_text()), ('old','before'))
        self.assertEqual(self.units[n.PANEL_UNIT][1], 'active')
        self.assertFalse(Path(str(app)+'.update.json').exists())

    @patch('netifay.time.sleep')
    def test_update_wrong_pid_reverts(self, sleep):
        app, menu = self.stage_update()
        n._update_ready(str(app))
        n.run.side_effect = lambda c, **kw: (0,'0') if c[1]=='show' else self.command(c)
        self.assertEqual(n._finish_update(str(app)), 'rolled_back')
        self.assertEqual((app.read_text(),menu.read_text()), ('old','before'))

    @patch('netifay.time.sleep')
    def test_update_ready_keeps_new_files(self, sleep):
        app, menu = self.stage_update()
        n._update_ready(str(app))
        n.run.side_effect = lambda c, **kw: (0,str(n.os.getpid())) if c[1]=='show' else self.command(c)
        self.assertEqual(n._finish_update(str(app)), 'ok')
        self.assertEqual(menu.read_text(), 'after')
        self.assertEqual(app.read_text(),Path(n.__file__).read_text())
        self.assertFalse(Path(str(app)+'.ready').exists())

    def test_update_worker_launch_failure(self):
        self.reject = lambda c:c[0]=='systemd-run'
        self.assertRaises(n.ApiError,self.stage_update)
        self.assertEqual((self.root/'netifay.py').read_text(), 'old')
        self.assertEqual((self.root/'install.sh').read_text(), 'before')
        self.assertFalse((self.root/'netifay.py.update.json').exists())

    def test_backhaul_manual_port_conflict(self):
        self.create()
        raw = self.original.decode().replace('ports = ["9080"]','ports = ["9088"]')
        self.assertNotEqual(raw,self.original.decode())
        self.assertRaises(n.ApiError,n.a_raw_save,dict(name=self.name,text=raw))
        self.assertEqual(self.file.read_bytes(),self.original)

    def test_restore_refuses_inactive_reservation(self):
        self.create()
        data,_ = n.make_backup()
        n.a_update(dict(self.request,name=self.name,services=[dict(port=9081,type='tcp')]))
        n.a_create(dict(self.request,port=3082))
        self.units['backhaul-iran3082.service'] = ('disabled','inactive')
        self.calls.clear()
        self.assertEqual(n._bk_info(data)['tunnels'][0]['status'],'bad')
        self.assertRaises(n.ApiError,n.restore_backup,data,{})
        self.assertFalse(any(c[1] in ('stop','disable','restart') for c in self.calls))

    def test_stale_gre_is_rejected(self):
        self.create()
        Path(n.p_gre(self.name)).write_text('old script')
        self.assertRaises(n.ApiError,n.make_backup)
        remove = n.os.remove
        def fail(path):
            if str(path)==n.p_gre(self.name):
                raise PermissionError()
            remove(path)
        with patch.object(n.os,'remove',side_effect=fail):
            self.assertRaises((n.ApiError,OSError),n.a_update,dict(self.request,name=self.name))
        self.assertEqual(self.file.read_bytes(),self.original)

    def test_icmp_same_port_two_protocols(self):
        params = dict(self.request,engine='icmp',remote_host='host.example.org')
        n.build_gen(params,preview=True)
        params['services'].append(dict(port=9080,type='udp'))
        self.assertRaises(n.ApiError,n.build_gen,params,preview=True)

    def test_generated_raw_files_are_readonly(self):
        for engine, name in [('icmp',self.name),('dnstt',self.name),('dnstt','kharej3080')]:
            with self.subTest(engine=engine,name=name), patch.object(n,'engine_of',return_value=engine):
                path = Path(n.p_cfg(name,engine))
                path.parent.mkdir(exist_ok=True)
                path.write_text('original')
                self.assertTrue(n.a_raw_get(dict(name=name))['readonly'])
                self.assertRaises(n.ApiError,n.a_raw_save,dict(name=name,text='changed'))
                self.assertEqual(path.read_text(),'original')

    def test_backhaul_heartbeat_limits(self):
        self.create()
        raw = self.original.decode().replace('heartbeat = 40','heartbeat = 830')
        self.assertRaises(n.ApiError,n.a_raw_save,dict(name=self.name,text=raw))
        self.assertRaises(n.ApiError,n.build_bh,dict(self.request,heartbeat=830),preview=True)
        self.assertEqual(n._bh_heartbeat(80,'iran','cdn'),80)
        self.assertRaises(n.ApiError,n._bh_heartbeat,81,'iran','cdn')
        self.file.write_text(raw)
        self.assertRaises(n.ApiError,n.make_backup)

    def test_portable_backup_still_checks_restore_host(self):
        self.xray()
        meta = Path(n.p_meta(self.name,'xray'))
        meta.write_text(json.dumps(dict(json.loads(meta.read_text()),mptcp=True)))
        with patch.object(n,'mptcp_supported',return_value=False):
            data,_ = n.make_backup()
            self.assertEqual(n._bk_info(data)['tunnels'][0]['status'],'bad')

    def test_move_checks_missing_binary_before_stopping(self):
        self.create()
        Path(n.BH_BIN).unlink()
        self.calls.clear()
        self.assertRaises(n.ApiError,self.move)
        self.assertFalse(any(c[1] in ('stop','disable','restart') for c in self.calls))
        self.assertEqual(self.file.read_bytes(),self.original)

    def test_optimize_apply_twice_and_restore(self):
        sysctl, limits = Path(n.SYSCTL_FILE),Path(n.LIMITS_FILE)
        sysctl.write_bytes(b'old sysctl')
        limits.write_bytes(b'old limits')
        limits.chmod(0o640)
        with patch.object(n,'a_optimize_get',return_value={'applied':True}):
            self.reject = lambda c: c[:2]==['sysctl','-p']
            self.assertRaises(n.ApiError,n.a_optimize,{})
            self.assertEqual((sysctl.read_bytes(),limits.read_bytes()),(b'old sysctl',b'old limits'))
            self.reject = lambda c: False
            n.a_optimize({})
            n.a_optimize({})
            self.reject = lambda c: c[0]=='sysctl'
            self.assertRaises(n.ApiError,n.a_optimize,dict(off=True))
            self.assertEqual(limits.read_text(),n.LIMITS_TEXT)
            self.reject = lambda c: False
            n.a_optimize(dict(off=True))
            self.assertEqual((sysctl.read_bytes(),limits.read_bytes()),(b'old sysctl',b'old limits'))
            self.assertEqual(limits.stat().st_mode & 0o777,0o640)
            sysctl.unlink()
            limits.unlink()
            n.a_optimize({})
            n.a_optimize(dict(off=True))
            self.assertFalse(limits.exists() or sysctl.exists())

    def test_partial_backup_listing(self):
        folder = Path(n.BACKUP_DIR)
        folder.mkdir(exist_ok=True)
        for name in ['good.tar.gz','bad.tar.gz']:
            (folder/name).touch()
        stat = n.os.stat
        def fail(path,*args,**kw):
            if str(path).endswith('bad.tar.gz'):
                raise OSError()
            return stat(path,*args,**kw)
        with patch.object(n.os,'stat',side_effect=fail):
            out = n.a_backup_list({})
        self.assertEqual([x['name'] for x in out['items']],['good.tar.gz'])
        self.assertIn('bad.tar.gz',out['errors'][0])

    def test_zip_uses_exact_binary_first(self):
        for first in (True,False):
            pieces = [('xray.sha256','digest'),('bin/xray',b'\x7fELFfake')]
            buf = io.BytesIO()
            with zipfile.ZipFile(buf,'w') as archive:
                for key,val in (pieces if first else reversed(pieces)):
                    archive.writestr(key,val)
            n.install_gen_bytes('xray',buf.getvalue())
            self.assertEqual(Path(n.gen_bin('xray')).read_bytes(),b'\x7fELFfake')


    def test_port_overlap_in_same_archive(self):
        items = [dict(engine='frp', name='iran3080'), dict(engine='frp', name='iran3081')]
        files = {'tunnels/%s.meta.json' % item['name']: json.dumps(
                 dict(self.request, engine='frp', remote_host='example.org')).encode() for item in items}
        with patch.object(n, 'core_ok', return_value=True):
            rows = n.plan_restore(dict(tunnels=items), files)
            self.assertEqual([r['status'] for r in rows], ['ok', 'bad'])
            self.assertIn('9080', rows[1]['msg'])

    def test_failed_edit_preserves_note(self):
        raw = self.xray()
        note = raw.parent/(self.name+'.notes.txt')
        note.write_text('note')
        self.reject = lambda c: c[1] == 'restart'
        params = dict(self.request, name=self.name, engine='xray', remote_host='example.org')
        self.assertRaises(n.ApiError, n.a_update, params)
        self.assertEqual(note.read_text(), 'note')

    def test_recovery_failure_is_reported(self):
        app, menu = self.stage_update()
        self.reject = lambda c: c[1]=='restart'
        with patch.object(n.time,'sleep'), patch.object(n,'__file__',str(app)):
            self.assertRaises(n.ApiError,n._finish_update,str(app))
            self.assertEqual(n._last_update(),'failed')
        self.assertEqual((app.read_text(),menu.read_text()), ('old','before'))
        self.assertTrue(Path(str(app)+'.update.json').exists())

    def test_changed_bind_port_is_rejected(self):
        self.create()
        raw = self.original.decode().replace(':3080"',':3083"')
        self.assertNotEqual(raw,self.original.decode())
        self.assertRaises(n.ApiError,n.a_raw_save,dict(name=self.name,text=raw))
        self.assertEqual(self.file.read_bytes(),self.original)

    def test_incomplete_optimization_rollback_is_reported(self):
        runtime = {'value':'previous'}
        def execute(c, **kw):
            if c[:2] == ['sysctl','-p']:
                runtime['value'] = 'changed'
                return 1, ''
            return 0,''
        with patch.object(n,'sys_read',side_effect=lambda p:runtime['value']):
            n.run.side_effect = execute
            self.assertRaisesRegex(n.ApiError,'بازگشت کامل',n.a_optimize,{})
        self.assertFalse(Path(n.SYSCTL_FILE).exists() or Path(n.LIMITS_FILE).exists())


    def test_preserve_manual_sysctl_changes(self):
        path = Path(n.SYSCTL_FILE)
        raw = n.OPT_TEXT + '# custom\n'
        path.write_text(raw)
        self.assertRaises(n.ApiError, n.a_optimize, {'off': True})
        self.assertEqual(path.read_text(), raw)
        path.unlink()
        with patch.object(n, 'a_optimize_get', return_value={'applied':True}):
            n.a_optimize({})
        path.write_text(raw)
        self.assertRaises(n.ApiError, n.a_optimize, {'off': True})
        self.assertEqual(path.read_text(), raw)

    def test_non_executable_core_before_move(self):
        self.create()
        Path(n.BH_BIN).chmod(0o644)
        self.calls.clear()
        self.assertRaises(n.ApiError, self.move)
        self.assertFalse(any(c[1] in ('stop','disable') for c in self.calls))

    def test_mixed_toml_quotes(self):
        self.create()
        raw = self.original.decode().replace('["9080"]', """["9080", '9081']""")
        self.assertRaises(n.ApiError,n.a_raw_save,dict(name=self.name,text=raw))
        self.assertEqual(self.file.read_bytes(),self.original)

    def test_damaged_reservation(self):
        self.create()
        data,_ = n.make_backup()
        n.a_delete(dict(name=self.name))
        name = n.a_create(dict(self.request,port=3082))['name']
        path = Path(n.p_toml(name))
        path.write_text(path.read_text().replace('heartbeat = 40','heartbeat = 830'))
        self.units[n.svc(name)] = ('disabled','inactive')
        self.assertEqual(n._bk_info(data)['tunnels'][0]['status'],'bad')
        self.assertRaises(n.ApiError,n.a_create,self.request)

    def test_addon_indeterminate(self):
        binary = Path(n.gen_bin('udpspeeder'))
        binary.parent.mkdir(exist_ok=True)
        binary.touch(mode=0o700)
        meta = Path(n.p_meta(self.name,'hysteria'))
        meta.parent.mkdir(exist_ok=True)
        meta.write_text('{"fec":"low","services":null}')
        self.assertRaises(n.ApiError,n.a_core_remove,dict(engine='udpspeeder'))
        self.assertTrue(binary.exists())

    def test_readonly_manual_archive(self):
        for eng in ('icmp','dnstt'):
            with patch.object(n,'engine_of',return_value=eng):
                path = Path(n.p_cfg(self.name,eng))
                path.parent.mkdir(exist_ok=True)
                path.write_text('live')
                pending = Path(str(path)+'.pending')
                pending.write_text('legacy')
                request = dict(name=self.name,text='legacy',archive_pending=True)
                self.assertRaises(n.ApiError,n.a_raw_save,dict(request,text='stale'))
                self.assertEqual(Path(n.a_raw_save(request)['archived']).read_text(),'legacy')
                self.assertEqual(path.read_text(),'live')
                self.assertFalse(pending.exists())

    def test_singleton_restore_preview(self):
        meta = Path(n.p_meta('kharej3081','icmp'))
        meta.parent.mkdir(exist_ok=True)
        meta.write_text('{}')
        item = dict(engine='icmp', name='kharej3080')
        files = {'tunnels/kharej3080.meta.json':json.dumps(self.request).encode()}
        with patch.object(n,'core_ok',return_value=True):
            r = n.plan_restore(dict(tunnels=[item]),files)[0]
            self.assertEqual(r['status'],'bad')
            self.assertIn('icmp',r['msg'])

    def test_duplicate_gre_preview(self):
        params = dict(self.request,engine='frp',mode='gre',local_domain='l.example.org',remote_domain='r.example.org')
        items = [dict(engine='frp',name='iran3080'),dict(engine='frp',name='iran3081')]
        files = {'tunnels/%s.meta.json'%i['name']: json.dumps(dict(params,gre_ip='10.1.%s.1'%j,
                 services=[dict(port=9080+j,type='tcp')])).encode() for j,i in enumerate(items)}
        with patch.object(n,'core_ok',return_value=True):
            r = n.plan_restore(dict(tunnels=items),files)
            self.assertEqual([x['status'] for x in r],['ok','bad'])
            self.assertIn('iran3080',r[1]['msg'])

    def test_manual_bh_limits(self):
        self.create()
        for key,val,invalid in [('keepalive_period',75,601),('channel_size',2048,65537),
                                ('mux_con',8,65),('mux_version',1,3)]:
            text = self.original.decode().replace(f'{key} = {val}',f'{key} = {invalid}')
            self.assertRaises(n.ApiError,n.a_raw_save,dict(name=self.name,text=text))
            row = n.plan_restore(dict(tunnels=[dict(name=self.name,engine='backhaul')]),
                                 {'tunnels/iran3080.toml':text.encode()})[0]
            self.assertEqual(row['status'],'bad')

    def test_internal_udp_collision(self):
        params = dict(services=[dict(type='udp',port=34040)])
        self.assertRaises(n.ApiError,n.alloc_layer_ports,params,dict(layer_ports=[34040,34041]))

    def test_multiple_restart_rows(self):
        self.create()
        n.restart_cron_set(self.name,'1h')
        self.jobs.append(self.jobs[-1].replace('0 * * * *','30 * * * *'))
        before = self.jobs.copy()
        self.assertRaises(n.ApiError,n.make_backup)
        self.assertRaises(n.ApiError,n.restart_cron_set,self.name,'')
        self.assertEqual(self.jobs,before)

    @patch('netifay.time.sleep')
    def test_update_result_full_disk(self,sleep):
        app,_ = self.stage_update()
        n._update_ready(str(app))
        n.run.side_effect = lambda c,**kw: (0,str(n.os.getpid())) if c[1]=='show' else self.command(c)
        with patch.object(n,'write_file',side_effect=OSError('full')),patch.object(n,'__file__',str(app)):
            self.assertEqual(n._finish_update(str(app)),'ok')
            self.assertEqual(n._last_update(),'ok')
        self.assertFalse(Path(str(app)+'.update.json').exists())

    def test_confirm_restart(self):
        self.create()
        self.reject = lambda c:c[1]=='is-active'
        self.assertRaises(n.ApiError,n.a_action,dict(name=self.name,op='restart'))
        self.assertNotIn(': OK',n.a_restart_all({})['log'][0])

    def test_udp_without_listener(self):
        name = n.a_create(dict(self.request,role='kharej',remote_host='example.org',transport='tcp',
                               services=[dict(port=9080,type='udp')]))['name']
        n.run.side_effect = lambda c,**kw:(0,'established') if c[0]=='ss' else self.command(c)
        self.assertFalse(n.a_port_test(dict(name=name))['rows'][0]['ok'])

    def test_missing_limits(self):
        values = {'/proc/sys/'+k.replace('.','/'):v for k,v in n.SYSCTL_SETTINGS}
        with patch.object(n,'sys_read',side_effect=lambda p:values.get(p,'')):
            n.a_optimize({})
            Path(n.LIMITS_FILE).unlink()
            self.assertFalse(n.a_optimize_get({})['applied'])
            Path(n.SYSCTL_FILE).unlink()
            self.assertTrue(n.a_optimize_get({})['configured'])
            n.a_optimize({'off':True})

    def test_directory_not_backup(self):
        Path(n.BACKUP_DIR,'old.tar.gz').mkdir(parents=True)
        self.assertEqual(n.a_backup_list({})['items'],[])


    def test_move_crash_recovery(self):
        import os
        import signal
        self.create()
        n.restart_cron_set(self.name,'1h')
        for stage in ('a_create','_finish_move'):
            with self.subTest(stage=stage):
                pid = os.fork()
                if not pid:
                    try:
                        with patch.object(n,stage,side_effect=lambda *a,**kw: os.kill(os.getpid(),signal.SIGKILL)):
                            self.move()
                    finally:
                        os._exit(1)
                self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid,0)[1]),-signal.SIGKILL)
                self.assertFalse(self.file.exists())
                self.assertTrue(Path(n._move_marker()).exists())
                self.jobs = ['# other','0 * * * * job #'+self.new]
                self.units[self.unit] = ('disabled','inactive')
                n._recover_move()
                self.assertEqual(self.file.read_bytes(),self.original)
                self.assertTrue(Path(n.p_service(self.name)).is_file())
                self.assertEqual(n.list_names(),[self.name])
                self.assertEqual(self.units[self.unit],('enabled','active'))
                self.assertEqual(n.restart_cron_get(self.name),'1h')
                self.assertIn('# other',self.jobs)
                self.assertFalse(any(j.endswith(self.new) for j in self.jobs))
                self.assertFalse(Path(n._move_marker()).exists())
                self.calls.clear()
                n._recover_move()
                self.assertFalse(self.calls)

    def test_journal_write_failure_before_stop(self):
        self.create()
        self.calls.clear()
        with patch.object(n.os,'fsync',side_effect=OSError('disk')):
            self.assertRaises(OSError,self.move)
        self.assertFalse(Path(n._move_marker()).exists())
        self.assertEqual(self.file.read_bytes(),self.original)
        self.assertFalse(any(c[1] in ('disable','stop') for c in self.calls))

    def test_two_editors_one_revision(self):
        import concurrent.futures
        self.create()
        view = n.a_get(dict(name=self.name))
        raw = n.a_raw_get(dict(name=self.name))
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(n.a_update,dict(view,heartbeat=h)) for h in (51,52)]
        self.assertEqual(sum(isinstance(j.exception(),n.ApiError) for j in jobs),1)
        self.assertRaises(n.ApiError,n.a_raw_save,dict(name=self.name,**raw))
        self.assertIn(n.load_tunnel(self.name)['heartbeat'],(51,52))

    def test_backup_file_limit(self):
        import os
        import resource
        import signal
        self.create()
        pid = os.fork()
        if not pid:
            signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE,(100,100))
            try:
                n.a_backup_create({})
            except OSError:
                os._exit(0)
            os._exit(1)
        self.assertEqual(os.waitpid(pid,0)[1],0)
        self.assertEqual(list(Path(n.BACKUP_DIR).iterdir()),[])

    def test_cert_renew_verification(self):
        now = int(n.time.time())
        before = dict(exists=True, expires=now+1000)
        for after in ({},dict(exists=True,expires=now-1),before):
            with patch.object(n,'cert_info',side_effect=[before,after]):
                self.assertRaises(n.ApiError,n.a_ssl_renew,dict(domain='demo.example.org',force=True))
        for delta in (0,2000):
            with patch.object(n,'cert_info',side_effect=[before,dict(before,expires=now+1000+delta)]):
                self.assertEqual(n.a_ssl_renew(dict(domain='demo.example.org'))['renewed'],bool(delta))

    def test_transport_unchanged(self):
        self.xray()
        view = n.a_get(dict(name=self.name))
        n.a_update(dict(view,transport='tcpmux'))
        self.assertEqual(n.load_tunnel(self.name)['transport'],view['transport'])


    def failed_port_move(self):
        self.create()
        self.reject = lambda c:c[1]=='start'
        self.assertRaises(n.ApiError,self.move)
        self.assertTrue(Path(n._move_marker()).is_file())

    def test_pending_move_blocks_stale_replay(self):
        self.failed_port_move()
        self.reject = lambda c:False
        self.assertRaises(n.ApiError,n.a_update,dict(self.request,name=self.name,heartbeat=55))
        self.assertRaises(n.ApiError,n.a_delete,dict(name=self.name))
        self.assertRaises(n.ApiError,n.a_create,dict(self.request,port=3081,services=[dict(port=9200,type='tcp')]))
        other = n.a_create(dict(self.request,port=3082,services=[dict(port=9201,type='tcp')]))['name']
        n.a_retry_move({})
        self.assertIn(other,n.list_names())
        n.a_update(dict(self.request,name=self.name,heartbeat=55))
        n._recover_move()
        self.assertEqual(n.load_tunnel(self.name)['heartbeat'],55)

    def test_recovery_failure_keeps_panel_available(self):
        self.failed_port_move()
        server = Mock()
        with patch.multiple(n,load_conf=Mock(),CONF={'hash':'test'},PanelServer=server,
                            harden_perms=Mock(),migrate_xray_reverse=Mock(),_update_ready=Mock()), \
                patch.object(n.sys,'argv',['netifay.py']),patch.object(n.threading,'Thread'), \
                patch.object(n.signal,'signal'),patch('builtins.print'):
            n.main()
        server.return_value.serve_forever.assert_called_once()
        with patch.object(n,'system_info',return_value={}):
            self.assertEqual(n.a_list({})['system']['pending_move'],[self.name,'iran3081'])
        self.reject = lambda c:False
        n.ACTIONS['retry_move']({})
        self.assertFalse(n._pending_move())

    def test_confirm_new_restore_destination(self):
        self.create()
        fn = n.a_backup_create({})['name']
        n.a_delete(dict(name=self.name))
        p = dict(name=fn,only=[self.name])
        self.assertRaises(n.ApiError,n.a_backup_restore_saved,p)
        p['preview'] = n.a_backup_info(p)['preview']
        n.a_create(dict(self.request,heartbeat=56))
        self.calls.clear()
        self.assertRaises(n.ApiError,n.a_backup_restore_saved,p)
        self.assertEqual(n.load_tunnel(self.name)['heartbeat'],56)
        self.assertFalse(any(c[1]=='stop' for c in self.calls))
        p['preview'] = n.a_backup_info(p)['preview']
        self.assertEqual(n.a_backup_restore_saved(p)['restored'],[self.name])

    def test_restore_confirm_service_state(self):
        self.create()
        fn = n.a_backup_create({})['name']
        p = dict(name=fn)
        p['preview'] = n.a_backup_info(p)['preview']
        n.a_action(dict(name=self.name,op='stop'))
        self.assertRaises(n.ApiError,n.a_backup_restore_saved,p)
        self.assertEqual(self.units[self.unit][1], 'inactive')

    def test_delete_stale_or_recreated(self):
        self.create()
        view = n.a_get(dict(name=self.name))
        n.a_update(dict(view,heartbeat=51))
        self.assertRaises(n.ApiError,n.ACTIONS['delete'],view)
        self.assertRaises(n.ApiError,n.ACTIONS['delete'],dict(name=self.name))
        fresh = n.a_get(dict(name=self.name))
        n.ACTIONS['delete'](fresh)
        n.a_create(dict(self.request,heartbeat=51))
        self.assertRaises(n.ApiError,n.ACTIONS['delete'],fresh)

    def client_setup(self):
        binary = Path(n.gen_bin('xray'))
        binary.parent.mkdir(exist_ok=True)
        binary.touch(mode=0o700)
        ctx = patch.multiple(n,parse_share_link=Mock(return_value=({},{})),gen_cl_xray=Mock(return_value='{}'))
        ctx.start()
        self.addCleanup(ctx.stop)
        n.a_cl_save(dict(name='demo',type='v2ray',config='example',dest='192.0.2.1',ports='8080'))

    def test_stale_client(self):
        self.client_setup()
        old = dict(n.a_cl_get(dict(name='demo')),edit=True)
        n.ACTIONS['cl_save'](dict(old,ports='8081'))
        self.assertRaises(n.ApiError,n.ACTIONS['cl_save'],dict(old,dest='192.0.2.2'))
        self.assertEqual(n.cl_load('demo')['ports'][0]['port'],8081)

    def test_pending_pair_promotion_failure(self):
        with patch.object(n,'engine_of',return_value='icmp'):
            path = Path(n.p_cfg(self.name,'icmp'))
            path.parent.mkdir(exist_ok=True)
            path.write_text('live')
            first,second = Path(str(path)+'.pending'),Path(str(path)+'.pending.next')
            first.write_text('one')
            second.write_text('two')
            p = dict(name=self.name,text='one',archive_pending=True)
            with patch.object(n.os,'replace',side_effect=OSError('disk')):
                self.assertRaises(OSError,n.a_raw_save,p)
            self.assertEqual((first.read_text(),second.read_text()),('one','two'))
            self.assertTrue(n.a_raw_get(p)['has_next'])
            result = n.a_raw_save(p)
            self.assertEqual(Path(result['archived']).read_text(),'one')
            self.assertEqual(first.read_text(),'two')
            first.rename(second)
            self.assertEqual(n.a_raw_get(p)['pending'],'two')

    def test_tunnel_edit_retains_state(self):
        self.create()
        for boot in ('enabled','disabled'):
            for runtime in ('inactive','active'):
                self.units[self.unit] = boot,runtime
                self.calls.clear()
                n.a_update(dict(self.request,name=self.name,heartbeat=53))
                raw = n.a_raw_get(dict(name=self.name))
                n.a_raw_save(dict(raw,name=self.name))
                self.assertEqual(self.units[self.unit],(boot,runtime))
                if runtime=='inactive':
                    self.assertFalse(any(c[1] in ('start','restart') for c in self.calls))

    def test_client_edit_retains_state(self):
        self.client_setup()
        unit = n.cl_unit('demo')
        for boot in ('enabled','disabled'):
            for runtime in ('inactive','active'):
                self.units[unit] = boot,runtime
                self.calls.clear()
                n.ACTIONS['cl_save'](dict(n.a_cl_get(dict(name='demo')),edit=True,ports='8082'))
                self.assertEqual(self.units[unit],(boot,runtime))
                if runtime=='inactive':
                    self.assertFalse(any(c[1] in ('start','restart') for c in self.calls))


def engine_round_trip(engine, role, mode):
    """Run real config generators with temporary files and fake host services."""
    def test(self):
        with patch.multiple(n, CORE_BIN=str(self.root/'core'), ensure_gen_cert=Mock(),
                            resolve_check=Mock(return_value=('192.0.2.1','192.0.2.2')),
                            resolve_ipv4=Mock(return_value='192.0.2.1'),
                            host_networks=Mock(return_value=[])), \
                patch.object(n.shutil,'which',return_value='/mockbin'):
            Path(n.CORE_BIN).touch(mode=0o700)
            if engine in n.GEN:
                for binary in n.GEN[engine]['bins']:
                    path = Path(n.gen_bin(engine, binary))
                    path.parent.mkdir(exist_ok=True)
                    path.touch(mode=0o700)
            params = dict(self.request, engine=engine, role=role, mode=mode,
                          remote_host='host.example.org', dns_domain='a.example.org',
                          resolver='udp:192.0.2.2:53', local_domain='l.example.org',
                          remote_domain='r.example.org',
                          gre_ip='10.1.0.1' if role=='iran' else '10.1.0.2')
            name = n.a_create(params)['name']
            path = Path(n.p_toml(name))
            original = path.read_bytes()
            data, _ = n.make_backup()
            n.a_delete(dict(name=name))
            self.assertFalse(path.exists())
            result = n.restore_backup(data,{})
            self.assertEqual(result['restored'],[name],result)
            self.assertEqual(path.read_bytes(),original)
            moved = n.a_update(dict(params,name=name,port=3081))
            self.assertEqual(moved['name'],role+'3081')
            self.assertEqual(n.list_names(),[role+'3081'])
    return test


for engine in ('rathole','backhaul') + n.ENGINES:
    for role in ('iran','kharej'):
        for mode in ('gre','direct'):
            if mode == 'gre' and engine in ('icmp','dnstt'):
                continue
            if mode == 'direct' and (engine == 'rathole' or (engine == 'iptables' and role == 'kharej')):
                continue
            setattr(Reliability, 'test_roundtrip_%s_%s_%s' % (engine,role,mode),
                    engine_round_trip(engine,role,mode))
