import json,urllib.request as http,xml.etree.ElementTree as ET
from datetime import datetime,timezone,timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
now=datetime.now(timezone.utc)
def get(url):
    with http.urlopen(http.Request(url,headers={'User-Agent':'RadarPT/1.0'}),timeout=25) as r:
        return r.read(15000000)
def collect():
    items={}; failed=[]
    def add(key,date,title,url,source,kev=False,score=None):
        if not url.startswith('https://') or not title:return
        row=items.setdefault(key,dict(id=key,date=date,title=title,links={},kev=False,score=None))
        row['links'][source]=url
        row['date']=max(date,row['date'])
        row['kev'] |= kev
        if score is not None:row['score']=score
    for name,url in [('CISA','https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json'),('NVD','https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate='+ (now-timedelta(days=2)).strftime('%Y-%m-%dT%H:00:00.000')+'&pubEndDate='+now.strftime('%Y-%m-%dT%H:%M:%S.000')),('BleepingComputer','https://www.bleepingcomputer.com/feed/'),('The Hacker News','https://feeds.feedburner.com/TheHackersNews'),('CERT-EU','https://cert.europa.eu/publications/security-advisories-rss')]:
        try:
            raw=get(url)
            if name=='CISA':
                for v in sorted(json.loads(raw)['vulnerabilities'],key=lambda x:x['dateAdded'],reverse=True)[:50]:
                    k=v['cveID']
                    add(k,v['dateAdded'],k+' · '+v['vendorProject']+' '+v['product'],'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search='+k,name,True)
            elif name=='NVD':
                for obj in json.loads(raw)['vulnerabilities']:
                    v=obj['cve'];k=v['id']
                    if v.get('vulnStatus')=='Rejected':continue
                    score=next((m['cvssData']['baseScore'] for ver in ['V40','V31','V30'] for m in v.get('metrics',{}).get('cvssMetric'+ver,[])),None)
                    desc=next((d['value'] for d in v['descriptions'] if d['lang']=='en'),'')
                    add(k,v['published'][:10],k+' · '+desc[:180]+('…' if len(desc)>180 else ''),'https://nvd.nist.gov/vuln/detail/'+k,name,score=score)
            else:
                for v in ET.fromstring(raw).iter('item'):
                    link=v.findtext('link','').strip()
                    add(link,parsedate_to_datetime(v.findtext('pubDate')).date().isoformat(),v.findtext('title'),link,name)
            if not any(name in i['links'] for i in items.values()):raise ValueError('Sem registos')
        except Exception as e:
            failed.append(name);print(name,e)
    if not items:raise RuntimeError('Sem dados. Manter publicação anterior.')
    return dict(time=now.isoformat(),failed=failed,items=sorted(items.values(),key=lambda x:x['date'],reverse=True))
if __name__=='__main__':Path('site/feed.json').write_text(json.dumps(collect()))
