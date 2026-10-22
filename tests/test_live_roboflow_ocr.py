import os
import json
import asyncio
import base64
from dotenv import load_dotenv
from inference_sdk import InferenceHTTPClient
import winocr
from PIL import Image

load_dotenv()
api_key = os.getenv('ROBOFLOW_API_KEY', '').strip()
workspace = os.getenv('ROBOFLOW_WORKSPACE', '').strip()
workflow_id = os.getenv('ROBOFLOW_WORKFLOW_ID', '').strip()
api_url = os.getenv('ROBOFLOW_API_URL', 'https://serverless.roboflow.com').strip()

client = InferenceHTTPClient(api_url=api_url, api_key=api_key)
test_image_path = os.environ.get('TEST_IMAGE', 'C:/Users/bos/.gemini/antigravity/brain/6ac2e9c2-5084-4dc6-8792-d6b30d6a677d/.user_uploaded/media_1792164737808_34ff453b.jpg')
print(f"Sending image to Roboflow workflow: {test_image_path} ...")
res = client.run_workflow(
    workspace_name=workspace,
    workflow_id=workflow_id,
    images={'image': test_image_path}
)
p = res[0]
print("Roboflow Response Keys:", list(p.keys()))
print("Gambling detected:", p.get('gambling_detected'))
print("Ad count:", p.get('ad_count'))

preds = p.get('predictions', {}).get('predictions', []) if isinstance(p.get('predictions'), dict) else []
print(f"Total banner predictions: {len(preds)}")
for idx, pred in enumerate(preds):
    cls = pred.get('class')
    conf = pred.get('confidence')
    print(f"  [{idx+1}] Class: {cls} | Confidence: {conf*100:.1f}% | Box: x={pred.get('x')}, y={pred.get('y')}, w={pred.get('width')}, h={pred.get('height')}")

output_img_b64 = p.get('output_image')
if output_img_b64:
    annotated_path = 'static/generated/roboflow/test_annotated_lk21.jpg'
    with open(annotated_path, 'wb') as f:
        f.write(base64.b64decode(output_img_b64))
    print(f"Annotated screenshot saved to: {annotated_path}")

async def run_ocr():
    orig_img = Image.open(test_image_path)
    W, H = orig_img.size
    print("\nRunning Windows OCR on detected banner crops...")
    for idx, pred in enumerate(preds):
        cx, cy, w, h = pred['x'], pred['y'], pred['width'], pred['height']
        x1 = max(0, int(cx - w / 2))
        y1 = max(0, int(cy - h / 2))
        x2 = min(W, int(cx + w / 2))
        y2 = min(H, int(cy + h / 2))
        crop = orig_img.crop((x1, y1, x2, y2))
        ocr_res = await winocr.recognize_pil(crop, 'en')
        print(f"  Banner #{idx+1} OCR: \"{ocr_res.text.strip()}\"")

asyncio.run(run_ocr())
