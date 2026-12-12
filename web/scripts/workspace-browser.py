from pathlib import Path
import os
from playwright.sync_api import sync_playwright,expect
source=Path(__file__).resolve().parents[1] / 'src' / 'app'
routes={}
for path in source.rglob('page.tsx'):
    endpoint='/'+'/'.join(p for p in path.relative_to(source).parts[:-1] if not p.startswith('('))
    routes[endpoint.rstrip('/')+'/']=''
routes.update({'/function/tasks/detail/':'?id=t-acme-web','/function/findings/detail/':'?id=f-1',
               '/function/engagements/detail/':'?id=1','/system/agents/detail/':'?key=auto','/chat/':'?c=1'})
base=os.environ.get('ARTEX_TEST_URL','http://127.0.0.1:18791')
failures=[]
with sync_playwright() as p:
    browser=p.chromium.launch(headless=True)
    for width in (320,390,768,1024,1440):
        wanted=routes if width in (390,1440) else {k:routes[k] for k in ('/dashboard/','/function/tasks/','/function/tasks/detail/','/function/findings/','/function/traffic/','/chat/','/system/llm/')}
        context=browser.new_context(viewport={'width':width,'height':920},reduced_motion='reduce')
        page=context.new_page()
        page.set_default_timeout(6000)
        page.on('pageerror',lambda e: failures.append((width,page.url,str(e))))
        tabs_checked=0
        for route, query in wanted.items():
            try:
                res=page.goto(base+route+query,wait_until='domcontentloaded',timeout=20000)
                page.wait_for_selector('[data-workspace]')
                assert res.ok, res.status
                slots=page.locator('[data-slot="tabs-trigger"]:visible')
                if width in (390,1440) and route not in ('/','/setup/','/login/'):
                    if route=='/function/tasks/detail/':
                        expect(page.locator('[role="tablist"]')).to_be_visible()
                    initial=[(tab.get_attribute('id'),tab.get_attribute('data-state')) for tab in slots.all() if tab.is_enabled()]
                    for tab_id,_ in initial:
                        if not tab_id:
                            continue
                        tab=page.locator('[id="'+tab_id+'"]')
                        if not tab.is_visible():
                            continue
                        tab.click()
                        expect(tab).to_have_attribute('data-state','active')
                        tabs_checked+=1
                sizes=page.evaluate('({w:document.documentElement.clientWidth, content:document.documentElement.scrollWidth})')
                assert sizes['content']<=sizes['w']+1,sizes
            except Exception as error:
                failures.append((width,route,str(error).split('\n')[0]))
        if width==390:
            page.goto(base+'/chat/?c=1',wait_until='domcontentloaded')
            page.get_by_role('button',name='Conversations',exact=True).click()
            expect(page.locator('#conversation-list')).to_be_visible()
            page.locator('#conversation-list').get_by_role('button').filter(has_text='Mapping the API authorization bypass surface').first.click()
            expect(page.locator('#conversation-list')).to_be_hidden()
            page.get_by_role('button',name='Toggle Sidebar').click()
            drawer=page.get_by_role('dialog',name='Sidebar')
            expect(drawer).to_be_visible()
            drawer.get_by_role('button',name='Runtime',exact=True).click()
            drawer.get_by_role('link',name='MCP',exact=True).click()
            expect(drawer).to_be_hidden()
            expect(page.get_by_role('heading',name='MCP',exact=True)).to_be_visible()
            page.goto(base+'/system/skills/')
            catalog=page.locator('#skills-catalog')
            expect(catalog).to_be_hidden()
            page.get_by_role('button',name='Skill library',exact=True).click()
            expect(catalog).to_be_visible()
            catalog.get_by_role('treeitem').first.click()
            expect(catalog).to_be_hidden()
            page.goto(base+'/function/findings/')
            critical=page.locator('button[aria-pressed]').filter(has_text='Critical').first
            expect(critical).to_have_attribute('aria-pressed','false')
            critical.click()
            expect(critical).to_have_attribute('aria-pressed','true')
            critical.click()
            expect(critical).to_have_attribute('aria-pressed','false')
        context.close()
        print(f'{width}px: {len(wanted)} routes, {tabs_checked} tab activations',flush=True)
    browser.close()
for failure in failures: print(failure,flush=True)
raise SystemExit(bool(failures))
