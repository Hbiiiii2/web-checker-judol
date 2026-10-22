import os
import io
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import app

def test_app_endpoints():
    app.config['TESTING'] = True
    client = app.test_client()

    print("1. Testing /health endpoint...")
    res = client.get('/health')
    assert res.status_code == 200
    print("   Health response:", res.get_json())

    print("2. Testing /check-image with user banner image...")
    banner_path = 'C:/Users/bos/.gemini/antigravity/brain/6ac2e9c2-5084-4dc6-8792-d6b30d6a677d/.user_uploaded/media_1792164737808_34ff453b.jpg'
    with open(banner_path, 'rb') as f:
        img_bytes = f.read()

    data = {
        'image': (io.BytesIO(img_bytes), 'test_banner.jpg')
    }
    res = client.post('/check-image', data=data, content_type='multipart/form-data')
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert 'Roboflow Advertisement Scan' in html
    assert 'Ekstraksi Teks Banner OCR' in html
    print("   Image test rendered successfully! Found Roboflow and OCR sections.")

if __name__ == '__main__':
    test_app_endpoints()
    print("\nALL ROUTE TESTS PASSED SUCCESSFULLY!")
