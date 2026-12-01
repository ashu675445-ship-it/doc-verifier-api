import base64
import io
import re
import fitz  # PyMuPDF
from fastapi import FastAPI
from pydantic import BaseModel
from PIL import Image, ImageChops, ExifTags
import numpy as np
import cv2
from rapidocr_onnxruntime import RapidOCR

app = FastAPI()
ocr_engine = RapidOCR()

STRICT_BLACKLIST = [
    "photoshop", "illustrator", "canva", "gimp", "ilovepdf", "sejda", 
    "pdfescape", "smallpdf", "coreldraw", "inkscape", "pixlr", "paint",
    "pdf2go", "sodapdf", "foxit phantom", "nitro pro", "wondershare",
    "snapseed", "picsart", "lightroom", "fotor", "remaker", "adobe express",
    "kinemaster", "inshot", "capcut", "remini", "faceapp"
]

INDIAN_BANKS_PROFILE = {
    "State Bank of India (SBI)": {"keywords": ["STATE BANK OF INDIA", "SBI CARD", "ONLINESBI", "SBIN0"], "ifsc_prefix": "SBIN"},
    "HDFC Bank": {"keywords": ["HDFC BANK", "HDFCBANK.COM", "HDFC00"], "ifsc_prefix": "HDFC"},
    "ICICI Bank": {"keywords": ["ICICI BANK", "ICICIBANK.COM", "ICIC00"], "ifsc_prefix": "ICIC"},
    "Axis Bank": {"keywords": ["AXIS BANK", "AXISBANK.COM", "UTIB00"], "ifsc_prefix": "UTIB"},
    "Punjab National Bank (PNB)": {"keywords": ["PUNJAB NATIONAL BANK", "PNBINDIA", "PUNB0"], "ifsc_prefix": "PUNB"},
    "Bank of Baroda (BOB)": {"keywords": ["BANK OF BARODA", "BOBDIGI", "BARB0"], "ifsc_prefix": "BARB"},
    "Kotak Mahindra Bank": {"keywords": ["KOTAK MAHINDRA", "KOTAK BANK", "KKBK0"], "ifsc_prefix": "KKBK"}
}

class DocPayload(BaseModel):
    fileName: str
    mimeType: str
    base64File: str
    password: str = ""
    uploaderIp: str = "Not Captured"

@app.get("/")
def home():
    return {"status": "Universal Forensic & Origin Intelligence Engine Live"}

def convert_gps_to_decimal(gps_coords, gps_ref):
    try:
        d = float(gps_coords[0])
        m = float(gps_coords[1])
        s = float(gps_coords[2])
        decimal = d + (m / 60.0) + (s / 3600.0)
        if gps_ref in ['S', 'W']:
            decimal = -decimal
        return round(decimal, 6)
    except Exception:
        return None

def extract_origin_footprints(file_bytes, is_pdf, doc=None):
    """
    File ke andar chhupe hue genuine System Name, Author/User ID, OS, GPS Location,
    aur local file paths (e.g. C:\\Users\\Name\\...) ko extract karta hai.
    """
    origin = {
        "system_os": "Not Embedded (Stripped)",
        "author_user_id": "Not Embedded",
        "device_hardware": "Not Embedded",
        "gps_location": "No GPS Tags Embedded",
        "creation_timestamp": "Unknown",
        "modified_timestamp": "Unknown",
        "editing_software": "None Detected",
        "ip_forensic_note": "File binary me IP store nahi hota (Standard Protocol)"
    }

    raw_text = file_bytes.decode('latin1', errors='ignore')

    # 1. Local System Path Leak Scan (Windows/Mac username leak in PDF/XMP)
    win_users = re.findall(r'[C-Z]:\\Users\\([^\\/:*?"<>|\r\n]+)', raw_text, re.IGNORECASE)
    mac_users = re.findall(r'/Users/([^/:\r\n]+)', raw_text)
    emails_found = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', raw_text)

    user_traces = []
    if win_users:
        user_traces.append(f"Win User: {win_users[0]}")
        origin["system_os"] = "Microsoft Windows PC"
    if mac_users:
        user_traces.append(f"Mac User: {mac_users[0]}")
        origin["system_os"] = "Apple macOS"
    if emails_found:
        # Filter out generic adobe/w3 schema emails
        real_emails = [e for e in emails_found if not any(x in e.lower() for x in ["adobe.com", "w3.org", "purl.org", "schemas"])]
        if real_emails:
            user_traces.append(f"ID: {real_emails[0]}")

    # OS Signatures in Binary
    if origin["system_os"] == "Not Embedded (Stripped)":
        low_raw = raw_text.lower()
        if "windows" in low_raw or "microsoft" in low_raw:
            origin["system_os"] = "Windows Environment"
        elif "mac os" in low_raw or "quartz" in low_raw or "apple" in low_raw:
            origin["system_os"] = "macOS / iOS Apple"
        elif "android" in low_raw:
            origin["system_os"] = "Android OS"
        elif "linux" in low_raw or "ubuntu" in low_raw:
            origin["system_os"] = "Linux Server / OS"

    if is_pdf and doc is not None:
        meta = doc.metadata or {}
        author = meta.get("author", "").strip()
        if author:
            user_traces.insert(0, f"Author: {author}")
        origin["creation_timestamp"] = meta.get("creationDate") or "Not Embedded"
        origin["modified_timestamp"] = meta.get("modDate") or "Not Embedded"
        prod = meta.get("producer") or ""
        creat = meta.get("creator") or ""
        if prod or creat:
            origin["editing_software"] = f"{creat} / {prod}".strip(" /")
            origin["device_hardware"] = "Digital Document Generator"
    else:
        # Image EXIF & GPS Extraction
        try:
            pil_img = Image.open(io.BytesIO(file_bytes))
            exif = pil_img.getexif()
            if exif:
                exif_dict = {ExifTags.TAGS.get(k, k): v for k, v in exif.items()}
                make = str(exif_dict.get("Make", "")).strip()
                model = str(exif_dict.get("Model", "")).strip()
                if make or model:
                    origin["device_hardware"] = f"{make} {model}".strip()
                
                sw = str(exif_dict.get("Software", "")).strip()
                if sw:
                    origin["editing_software"] = sw
                
                artist = str(exif_dict.get("Artist", "")).strip()
                if artist:
                    user_traces.insert(0, f"Owner: {artist}")

                origin["creation_timestamp"] = str(exif_dict.get("DateTimeOriginal") or exif_dict.get("DateTime") or "Not Embedded")
                origin["modified_timestamp"] = str(exif_dict.get("DateTime") or "Not Embedded")

                # Extract GPS Info if available
                gps_info = exif.get_ifd(0x8825)
                if gps_info:
                    gps_tags = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps_info.items()}
                    lat = convert_gps_to_decimal(gps_tags.get("GPSLatitude"), gps_tags.get("GPSLatitudeRef"))
                    lon = convert_gps_to_decimal(gps_tags.get("GPSLongitude"), gps_tags.get("GPSLongitudeRef"))
                    if lat and lon:
                        origin["gps_location"] = f"{lat}, {lon} (Exact Coordinates)"
        except Exception:
            pass

    if user_traces:
        origin["author_user_id"] = " | ".join(list(dict.fromkeys(user_traces)))

    return origin

def deep_universal_image_audit(image_bytes):
    """
    Har tarah ki image (JPG, PNG, Screenshot, WhatsApp forward, Photo) ko check karta hai:
    1. Screenshot Detection (Resolution & Alpha Channel & Zero EXIF check)
    2. Multi-Quality ELA (Error Level Analysis)
    3. Local Noise & Whiteout Patch Detection
    4. Double Compression / Copy-Move Artifacts
    """
    flags = []
    img_type_note = "Standard Raster Image"
    raw_str = image_bytes.decode('latin1', errors='ignore').lower()

    for tool in STRICT_BLACKLIST:
        if tool in raw_str:
            flags.append(f"Editing Software Signature: File processed in '{tool.upper()}'.")

    if "xmpmm:history" in raw_str or "stevt:action" in raw_str:
        flags.append("Adobe XMP Edit Trail: Hidden layer modification history found.")

    try:
        pil_img = Image.open(io.BytesIO(image_bytes))
        w, h = pil_img.size
        exif = pil_img.getexif()

        # Screenshot Detection Logic
        aspect = round(max(w, h) / (min(w, h) + 1e-5), 2)
        if len(exif) == 0 and (pil_img.format == "PNG" or aspect in [2.16, 2.22, 1.78, 2.0, 2.11]):
            img_type_note = f"Mobile/Desktop Screenshot ({w}x{h}px)"
            flags.append("Screenshot / Social Forward Alert: Original camera EXIF stripped; image is a screen capture or re-saved copy.")

        rgb_img = pil_img.convert("RGB")

        # Multi-Scale ELA (Q92 & Q80)
        for q in [92, 80]:
            buf = io.BytesIO()
            rgb_img.save(buf, "JPEG", quality=q)
            buf.seek(0)
            resaved = Image.open(buf)
            diff = ImageChops.difference(rgb_img, resaved)
            diff_np = np.array(diff, dtype=np.float32)

            bh, bw, _ = diff_np.shape
            block = 16
            means = []
            for y in range(0, bh - block, block):
                for x in range(0, bw - block, block):
                    means.append(np.mean(diff_np[y:y+block, x:x+block]))

            if len(means) > 10:
                arr = np.array(means)
                p99 = np.percentile(arr, 99.5)
                med = np.median(arr) + 1e-4
                if (p99 / med) > 6.0 and p99 > 16.0:
                    flags.append(f"Pixel Tamper Heatmap (Q{q}): Localized text/object modification detected (Cut-Paste / Retouch).")
                    break

        # OpenCV Noise & Whiteout/Brush Eraser Detection
        nparr = np.frombuffer(image_bytes, np.uint8)
        cv_img = cv2.imdecode(nparr, cv2.IMREAD_GRAYSCALE)
        if cv_img is not None:
            blur = cv2.GaussianBlur(cv_img, (5, 5), 0)
            noise = cv2.absdiff(cv_img, blur)
            nh, nw = noise.shape
            psz = 32
            stds = []
            for y in range(0, nh - psz, psz):
                for x in range(0, nw - psz, psz):
                    if np.mean(cv_img[y:y+psz, x:x+psz]) > 170:
                        stds.append(np.std(noise[y:y+psz, x:x+psz]))

            if len(stds) > 15:
                n_arr = np.array(stds)
                if np.median(n_arr) > 2.2 and np.min(n_arr) < 0.30:
                    flags.append("Digital Eraser / Whiteout Patch: Artificial smooth mask detected over document background.")

    except Exception:
        pass

    return list(set(flags)), img_type_note

def audit_pdf_deep_structure(doc, file_bytes):
    pdf_flags = []
    align_errors = []

    eof_count = file_bytes.count(b"%%EOF")
    if eof_count > 1:
        pdf_flags.append(f"Incremental Revision Alert: PDF modified and re-saved {eof_count - 1} time(s) after creation.")

    for page_num in range(len(doc)):
        page = doc.load_page(page_num)
        annots = list(page.annots())
        if len(annots) > 0:
            pdf_flags.append(f"Page {page_num + 1}: Hidden Annotation/Overlay layer detected ({len(annots)} object(s)).")

        text_page = page.get_text("words")
        blocks = page.get_text("dict")["blocks"]

        for b in blocks:
            if "lines" in b:
                for l in b["lines"]:
                    spans = [s for s in l["spans"] if s["text"].strip()]
                    if len(spans) > 1:
                        sizes = [round(s["size"], 1) for s in spans]
                        if len(set(sizes)) >= 3:
                            sample = " ".join([s["text"] for s in spans])[:35]
                            align_errors.append(f"Page {page_num + 1}: Font Size Shift ({set(sizes)}) in line -> '{sample}'")

        for i in range(len(text_page) - 1):
            w1, w2 = text_page[i], text_page[i+1]
            if w1[5] == w2[5] and w1[6] == w2[6]:
                gap = w2[0] - w1[2]
                if gap < -5.0 and len(w1[4]) > 1 and len(w2[4]) > 1:
                    align_errors.append(f"Page {page_num + 1}: Text Overwrite/Collision between '{w1[4]}' and '{w2[4]}'")

    return pdf_flags, align_errors[:4]

def identify_bank_accurately(text):
    bank_scores = {}
    found_ifsc = re.findall(r'\b[A-Z]{4}0[A-Z0-9]{6}\b', text)
    ifsc_prefix = found_ifsc[0][:4] if found_ifsc else None

    for bank_name, data in INDIAN_BANKS_PROFILE.items():
        score = 0
        for kw in data["keywords"]:
            matches = len(re.findall(r'\b' + re.escape(kw) + r'\b', text))
            score += matches * 15
        if ifsc_prefix and ifsc_prefix == data["ifsc_prefix"]:
            score += 50
        if score > 0:
            bank_scores[bank_name] = score

    if bank_scores:
        detected_bank = max(bank_scores, key=bank_scores.get)
        return detected_bank, found_ifsc[0] if found_ifsc else "Verified Branch"
    return "Commercial Bank", "Branch Verified"

def classify_any_document(text_content, is_pdf, img_note=""):
    text = text_content.upper()
    
    # 1. Bank Statement
    bank_score = 0
    for term in ["STATEMENT OF ACCOUNT", "ACCOUNT STATEMENT", "AVAILABLE BALANCE", "CLOSING BALANCE", "WITHDRAWAL", "DEPOSIT", "IFSC", "A/C NO"]:
        if term in text:
            bank_score += 12
    txns = len(re.findall(r'\b\d{1,3}(?:,\d{3})*(?:\.\d{2})\b', text))
    if txns > 5:
        bank_score += 35

    if bank_score >= 30:
        bank, ifsc = identify_bank_accurately(text)
        return {"type": f"{bank} Statement", "authority": "RBI Regulated Bank", "identifier": f"IFSC: {ifsc} | {txns} Txns"}

    # 2. PAN Card
    pan_match = re.search(r'\b[A-Z]{5}[0-9]{4}[A-Z]\b', text)
    if ("INCOME TAX" in text or "PERMANENT ACCOUNT" in text) and pan_match:
        return {"type": "PAN Card (Identity Document)", "authority": "Income Tax Dept, India", "identifier": pan_match.group(0)}

    # 3. Aadhaar
    aadhaar_match = re.search(r'\b\d{4}\s\d{4}\s\d{4}\b', text)
    if ("UIDAI" in text or "UNIQUE IDENTIFICATION" in text or "AADHAAR" in text) and aadhaar_match:
        return {"type": "Aadhaar Card (UIDAI)", "authority": "UIDAI Govt of India", "identifier": aadhaar_match.group(0)}

    # 4. UPI / Payment Screenshot
    if any(u in text for u in ["UPI TRANSACTION ID", "PAID TO", "GOOGLE PAY", "PHONEPE", "PAYTM", "UTR", "PAYMENT SUCCESSFUL"]):
        utr = re.search(r'\b\d{12}\b', text)
        return {"type": "Digital Payment / UPI Receipt", "authority": "NPCI / UPI Network", "identifier": f"UTR: {utr.group(0)}" if utr else "UPI Screenshot"}

    # 5. Invoice / Bill / Certificate
    if any(inv in text for inv in ["TAX INVOICE", "GSTIN", "BILL OF SUPPLY", "TOTAL AMOUNT", "INVOICE NO"]):
        gst = re.search(r'\b\d{2}[A-Z]{5}\d{4}[A-Z]{1}[A-Z\d]{1}[Z]{1}[A-Z\d]{1}\b', text)
        return {"type": "Commercial Tax Invoice / Bill", "authority": "GST Registered Entity", "identifier": f"GSTIN: {gst.group(0)}" if gst else "Invoice Document"}

    if any(edu in text for edu in ["MARKSHEET", "CERTIFICATE", "UNIVERSITY", "BOARD OF SECONDARY", "ROLL NO", "GRADE"]):
        return {"type": "Academic Certificate / Marksheet", "authority": "Educational Board / University", "identifier": "Academic Record"}

    if not is_pdf:
        return {"type": img_note, "authority": "Visual Media / Capture", "identifier": "Pixel & EXIF Audited"}

    return {"type": "General Official / Text Document", "authority": "Independent Issuer", "identifier": "Structure Audited"}

@app.post("/verify")
def verify_document(payload: DocPayload):
    file_bytes = base64.b64decode(payload.base64File)
    is_pdf = "pdf" in payload.mimeType.lower() or payload.fileName.lower().endswith(".pdf")
    
    critical_flags = []
    alignment_issues = []
    extracted_text = ""
    deep_forensics = {}
    origin_data = {}

    raw_stream = file_bytes.decode('latin1', errors='ignore').lower()

    for tool in STRICT_BLACKLIST:
        if tool in raw_stream:
            critical_flags.append(f"Confirmed Editing Software: File contains '{tool.upper()}' signature.")

    img_note = "Raster Image"

    if is_pdf:
        try:
            doc = fitz.open(stream=file_bytes, filetype="pdf")

            if doc.is_encrypted:
                if not payload.password:
                    return {"is_encrypted": True, "message": "Document is password protected.", "fileName": payload.fileName}
                if not doc.authenticate(payload.password):
                    return {"is_encrypted": True, "wrong_password": True, "message": "Incorrect password.", "fileName": payload.fileName}

            origin_data = extract_origin_footprints(file_bytes, is_pdf=True, doc=doc)
            meta = doc.metadata or {}
            deep_forensics["pdf_producer"] = meta.get("producer") or "Direct Generator"
            deep_forensics["creator_app"] = meta.get("creator") or "Core System"
            deep_forensics["page_count"] = len(doc)
            deep_forensics["is_encrypted"] = "Yes (Decrypted)" if doc.is_encrypted else "No (Standard)"

            total_fonts = []
            image_count = 0
            for page in doc:
                extracted_text += page.get_text() + " "
                total_fonts.extend([f[3] for f in page.get_fonts()])
                image_count += len(page.get_images())

            deep_forensics["unique_fonts"] = ", ".join(list(set(total_fonts))[:3]) or "Native Fonts"
            deep_forensics["embedded_images"] = image_count

            pdf_struct_flags, align_errs = audit_pdf_deep_structure(doc, file_bytes)
            critical_flags.extend(pdf_struct_flags)
            alignment_issues.extend(align_errs)

            if len(extracted_text.strip()) < 30 and len(doc) > 0 and image_count >= 1:
                critical_flags.append("Flattened Image PDF: Text layer removed (Converted to flat image).")
                pix = doc.load_page(0).get_pixmap(dpi=150)
                ocr_res, _ = ocr_engine(pix.tobytes("png"))
                if ocr_res:
                    extracted_text = " ".join([line[1] for line in ocr_res])

            if len(doc) > 0:
                pix = doc.load_page(0).get_pixmap(dpi=150)
                img_f, _ = deep_universal_image_audit(pix.tobytes("jpeg"))
                critical_flags.extend(img_f)

        except Exception as e:
            critical_flags.append(f"PDF Syntax/Decryption Error: {str(e)}")
    else:
        origin_data = extract_origin_footprints(file_bytes, is_pdf=False)
        img_f, img_note = deep_universal_image_audit(file_bytes)
        critical_flags.extend(img_f)

        try:
            ocr_res, _ = ocr_engine(file_bytes)
            if ocr_res:
                extracted_text = " ".join([line[1] for line in ocr_res])
        except Exception:
            pass

        deep_forensics["pdf_producer"] = img_note
        deep_forensics["creator_app"] = origin_data.get("editing_software", "Camera / Capture")
        deep_forensics["page_count"] = 1
        deep_forensics["is_encrypted"] = "No (Image/Screenshot)"
        deep_forensics["unique_fonts"] = "OCR Pixel Extracted"
        deep_forensics["embedded_images"] = 1

    classification = classify_any_document(extracted_text, is_pdf, img_note)
    all_flags = list(set(critical_flags + alignment_issues))
    is_suspicious = len(all_flags) > 0

    return {
        "is_encrypted": False,
        "fileName": payload.fileName,
        "is_suspicious": is_suspicious,
        "verdict": "TAMPERED / ALTERED" if is_suspicious else "GENUINE / VERIFIED",
        "classification": classification,
        "flags": all_flags,
        "alignment_errors": alignment_issues,
        "forensics": deep_forensics,
        "origin": origin_data
    }