import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import sync
class Tests(unittest.TestCase):
    def test_normalize(self):
        out,skip=sync.normalize('# x\nDOMAIN,Example.com\nDOMAIN,example.com\nURL-REGEX,foo\nDOMAIN-SUFFIX,github.com\nDOMAIN,api.github.com\nDOMAIN,foo.skk.moe\nDOMAIN,*.bad.com\n', ['api.github.com'])
        self.assertEqual(out,['DOMAIN,example.com']); self.assertEqual(skip,5)
    def test_invalid_custom(self):
        with self.assertRaises(ValueError):sync.normalize('DOMAIN,example.com,PROXY',strict=True)
    def test_guard(self):
        with self.assertRaises(ValueError):sync.validate_change(set(map(str,range(30))),['0'],1,100)
        with self.assertRaises(ValueError):sync.validate_change(set(),[],1,100)
    def test_overlap(self):self.assertEqual(sync.overlap('DOMAIN,api.example.com',{'DOMAIN-SUFFIX,example.com':['A']}),{'A'})
    def test_transaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp); (r/'Custom').mkdir();(r/'Reports').mkdir();(r/'Rules').mkdir();
            (r/'Custom/a.list').write_text('');(r/'Custom/b.list').write_text('');(r/'Rules/a.list').write_text('DOMAIN,old.test\n')
            m={'license_url':'https://license','baseline':[],'references':[],'mirrors':[dict(id=x,url='https://'+x,output='Rules/'+x+'.list',path=x+'.conf',exclude=[],min=1,max=10,policy='P') for x in 'ab']}; (r/'sources.json').write_text(json.dumps(m))
            def fetch(url):
                if url.endswith('license'):return 'GNU AFFERO GENERAL PUBLIC LICENSE\n'+'x'*22000
                if url.endswith('/a'):return '# License: AGPL 3.0\nDOMAIN,new.test\n'
                raise OSError('offline')
            with patch.object(sync,'ROOT',r),patch.object(sync,'fetch',side_effect=fetch):
                with self.assertRaises(OSError):sync.sync()
            self.assertEqual((r/'Rules/a.list').read_text(),'DOMAIN,old.test\n')
            self.assertFalse((r/'Rules/b.list').exists())
if __name__=='__main__':unittest.main()
