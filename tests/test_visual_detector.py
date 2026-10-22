import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import visual_detector
import json

test_img = 'C:/Users/bos/.gemini/antigravity/brain/6ac2e9c2-5084-4dc6-8792-d6b30d6a677d/.user_uploaded/media_1792164737808_34ff453b.jpg'
res = visual_detector.analyze_target_visual_and_ocr(image_path=test_img)

print("Visual Judol Flag:", res['visual_judol_flag'])
print("Roboflow Enabled:", res['roboflow']['enabled'])
print("Gambling detected:", res['roboflow']['gambling_detected'])
print("Ad count:", res['roboflow']['ad_count'])
print("Annotated image URL:", res['roboflow']['annotated_image_url'])
print("Annotated image path exists:", bool(res['roboflow']['annotated_image_path']))
print("OCR keywords found:", res['ocr']['ocr_keywords_found'])
print("Total OCR banner items:", len(res['ocr']['ocr_items']))

for item in res['ocr']['ocr_items']:
    print(f"  Banner #{item['banner_index']} ({item['class']} - {item['confidence']*100:.1f}%):")
    print(f"    Text: \"{item['text']}\"")
    print(f"    Keywords: {item['keywords']}")
