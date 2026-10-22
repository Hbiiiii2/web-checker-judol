import os
import io
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app
from playwright.sync_api import sync_playwright

app.config['TESTING'] = True
client = app.test_client()

# 1. Get Home HTML
res_home = client.get('/')
home_html = res_home.get_data(as_text=True)

# 2. Get Result HTML with test image
banner_path = 'C:/Users/bos/.gemini/antigravity/brain/6ac2e9c2-5084-4dc6-8792-d6b30d6a677d/.user_uploaded/media_1792164737808_34ff453b.jpg'
with open(banner_path, 'rb') as f:
    img_bytes = f.read()
data = {'image': (io.BytesIO(img_bytes), 'banner.jpg')}
res_result = client.post('/check-image', data=data, content_type='multipart/form-data')
result_html = res_result.get_data(as_text=True)

# Save to temp files
os.makedirs('static/generated/mobile_test', exist_ok=True)
with open('static/generated/mobile_test/home.html', 'w', encoding='utf-8') as f:
    f.write(home_html)
with open('static/generated/mobile_test/result.html', 'w', encoding='utf-8') as f:
    f.write(result_html)

# Capture screenshots using Playwright mobile viewport
home_abs = os.path.abspath('static/generated/mobile_test/home.html')
result_abs = os.path.abspath('static/generated/mobile_test/result.html')

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    # iPhone 14 viewport
    context = browser.new_context(viewport={'width': 390, 'height': 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
    
    page = context.new_page()
    page.goto(f'file:///{home_abs}')
    page.screenshot(path='static/generated/mobile_test/mobile_home.png', full_page=True)
    print("Mobile Home Screenshot saved: static/generated/mobile_test/mobile_home.png")

    page.goto(f'file:///{result_abs}')
    page.screenshot(path='static/generated/mobile_test/mobile_result.png', full_page=True)
    print("Mobile Result Screenshot saved: static/generated/mobile_test/mobile_result.png")
    
    browser.close()

print("Mobile rendering verification completed successfully!")
