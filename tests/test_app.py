import unittest
from unittest.mock import patch
from app import app

class TestWebApp(unittest.TestCase):
    """Test suite untuk endpoint Flask Web Checker Judol."""

    def setUp(self):
        self.app = app
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()

    def test_01_health_endpoint(self):
        """Memastikan endpoint /health mengembalikan 200 dan ml_loaded=True."""
        response = self.client.get('/health')
        self.assertEqual(response.status_code, 200)

        data = response.get_json()
        self.assertIsNotNone(data)
        self.assertEqual(data.get('status'), 'healthy')
        self.assertTrue(data.get('ml_loaded'))

    def test_02_home_route(self):
        """Memastikan halaman home (/) dan (/home) dapat diakses dengan sukses."""
        resp_root = self.client.get('/')
        self.assertEqual(resp_root.status_code, 200)

        resp_home = self.client.get('/home')
        self.assertEqual(resp_home.status_code, 200)

    @patch('app.capture_url_screenshot')
    @patch('app.analyze_with_roboflow')
    def test_03_check_website_safe_url(self, mock_roboflow, mock_screenshot):
        """Menguji flow pemeriksaan website untuk URL yang aman."""
        mock_screenshot.return_value = {'ok': False, 'error': '', 'relative_path': ''}
        mock_roboflow.return_value = {
            'enabled': False,
            'error': '',
            'gambling_detected': False,
            'ad_count': 0,
            'predictions': [],
            'annotated_image_url': '',
        }

        response = self.client.get('/check-website?url=https://kemkes.go.id/layanan-publik')
        self.assertEqual(response.status_code, 200)
        # Halaman hasil harus mengandung info hasil
        html = response.get_data(as_text=True)
        self.assertIn("kemkes.go.id", html.lower())

    @patch('app.capture_url_screenshot')
    @patch('app.analyze_with_roboflow')
    def test_04_check_website_judol_url(self, mock_roboflow, mock_screenshot):
        """Menguji flow pemeriksaan website untuk URL yang terindikasi judol."""
        mock_screenshot.return_value = {'ok': True, 'error': '', 'relative_path': 'mock.png'}
        mock_roboflow.return_value = {
            'enabled': True,
            'error': '',
            'gambling_detected': True,
            'ad_count': 2,
            'predictions': [{'class': 'gambling ad', 'confidence': 0.95}],
            'annotated_image_url': '',
        }

        response = self.client.get('/check-website?url=https://slot777-gacor.xyz/maxwin')
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("slot777-gacor.xyz", html.lower())

    def test_05_check_website_empty_url(self):
        """Menguji akses /check-website tanpa parameter url."""
        response = self.client.get('/check-website')
        self.assertEqual(response.status_code, 200)

if __name__ == "__main__":
    unittest.main()
