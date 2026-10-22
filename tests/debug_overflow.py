import os
from playwright.sync_api import sync_playwright

result_abs = os.path.abspath('static/generated/mobile_test/result.html')
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    context = browser.new_context(viewport={'width': 390, 'height': 844}, is_mobile=True, has_touch=True)
    page = context.new_page()
    page.goto(f'file:///{result_abs}')
    
    overflowing = page.evaluate('''() => {
        const results = [];
        const all = document.querySelectorAll('*');
        for (const el of all) {
            const rect = el.getBoundingClientRect();
            if (rect.width > 391 || el.scrollWidth > 391) {
                results.push({
                    tag: el.tagName,
                    id: el.id,
                    className: String(el.className),
                    width: Math.round(rect.width),
                    scrollWidth: Math.round(el.scrollWidth),
                    snippet: el.innerText ? el.innerText.slice(0, 50).replace(/\\n/g, ' ') : ''
                });
            }
        }
        return results;
    }''')
    print(f"Total overflowing elements: {len(overflowing)}")
    for item in overflowing[:30]:
        snippet = item['snippet'].encode('ascii', errors='ignore').decode('ascii')
        print(f"  {item['tag']} (class='{item['className']}', id='{item['id']}'): width={item['width']}, scrollWidth={item['scrollWidth']} : {snippet}")
    browser.close()
