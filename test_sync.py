import unittest, copy
from sync import select, asset_name
class MirrorTests(unittest.TestCase):
    def setUp(self):
        self.row={'id':'11111111-2222-3333-4444-555555555555','target':'hub','kind':'install','version':'1.0.17','sha256':'a'*64,'bytes':8,'filename':'FoxHub.msi','review_ref':'review'}
        self.release={**self.row,'widgetId':'hub','url':'/download/'+self.row['id'],'label':'Fox Hub'}
        self.cat={'widgets':[{'id':'hub','name':'Fox Hub','desc':'test','category':'Utilities','files':['do not copy']}],'admin':True,'releases':[self.release]}
        self.policy={'releases':[self.row]}
    def test_exact_public_only(self):
        output=select(self.cat,self.policy)
        self.assertEqual(len(output['releases']),1)
        self.assertNotIn('admin',output);self.assertNotIn('files',output['widgets'][0])
        self.assertEqual(asset_name(self.row),self.row['id']+'.msi')
    def test_private_and_unsigned_excluded(self):
        for r in ({**self.release,'privateWidget':'secret'},{**self.release,'id':'22222222-2222-3333-4444-555555555555'}):
            self.assertEqual(select({**self.cat,'releases':[r]},self.policy)['releases'],[])
    def test_mismatch_and_duplicate_rejected(self):
        for releases in [[{**self.release,'sha256':'b'*64}],[self.release,self.release]]:
            with self.assertRaises(ValueError):select({**self.cat,'releases':releases},self.policy)
    def test_widget_install_and_update_are_both_mirrored(self):
        install={**self.row,'target':'goal','version':'1.0.2','filename':'FoxGoal-1.0.2-Windows-x64.zip'}
        update={**install,'id':'22222222-3333-4444-5555-666666666666','kind':'update','filename':'FoxGoal-1.0.2-Update.zip','sha256':'b'*64}
        releases=[{**row,'widgetId':'goal','url':'/download/'+row['id'],'label':'Fox Goal'} for row in (install,update)]
        result=select({'widgets':[{'id':'goal','name':'Fox Goal'}],'releases':releases},{'releases':[install,update]})
        self.assertEqual([(r['kind'],r['version']) for r in result['releases']],[('install','1.0.2'),('update','1.0.2')])
        self.assertEqual(len({asset_name(r) for r in result['releases']}),2)
        self.assertTrue(all(r['widgetId']=='goal' for r in result['releases']))
