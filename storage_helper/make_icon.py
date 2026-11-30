"""Generate a simple app icon (run once: python -m storage_helper.make_icon)."""
from PIL import Image, ImageDraw

img = Image.new("RGBA", (256, 256), (30, 41, 59, 255))
d = ImageDraw.Draw(img)
d.rounded_rectangle([28, 28, 228, 228], radius=40, fill=(37, 99, 235, 255))
# hard-drive platter + arm
d.ellipse([70, 60, 186, 176], outline=(255, 255, 255, 255), width=10)
d.ellipse([108, 98, 148, 138], fill=(255, 255, 255, 255))
d.line([150, 130, 200, 200], fill=(255, 255, 255, 255), width=10)
img.save("storage_helper/icon.ico", sizes=[(256, 256), (128, 128), (64, 64), (32, 32), (16, 16)])
print("icon.ico written")
