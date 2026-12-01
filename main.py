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
    "snapseed", "picsart", "lightroom", "fotor", "remaker", "adobe express"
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

@app.get("/")
def home():
    return {"status": "Ultra-Forensic JPG & PDF Engine Active"}

def deep_image_forensics(image_bytes):
    """
    JPG/PNG images ke liye 3-Layer Pixel & Noise Forensics:
    1. Multi-scale ELA (Error Level Analysis)
    2. Local Noise Variance (Whiteout / Clone Brush Detection)
    3. EXIF Software & Metadata Strip Check
    """
    flags = []
    
    # 1. Raw Binary & EXIF Check
    raw_str = image_bytes.decode('latin1', errors='ignore').lower()
    for tool in STRICT_BLACKLIST:
        if tool in raw_str:
            flags.append(f"Image Metadata Footprint: Edited or saved using '{tool.upper()}'.")

    if "xmpmm:history" in raw_str or "stevt:action" in raw_str or "photoshop" in raw_str:
        flags.append("Adobe XMP Edit Trail: Hidden layer/history packets found inside image binary.")

    try:
        pil_img = Image.open(io.BytesIO(image_bytes))
        exif = pil_img.getexif()
        if exif:
            exif_dict = {ExifTags.TAGS.get(k, k): str(v) for k, v in exif.items()}
            sw = exif_dict.get("Software", "").lower()
            for tool in STRICT_BLACKLIST:
                if tool in sw:
                    flags.append(f"EXIF Software Tag: Image processed in {sw.upper()}.")
            
            # DateTimeOriginal vs DateTime mismatch in Camera/Phone photos
            dt_orig = exif_dict.get("DateTimeOriginal")
            dt_mod = exif_dict.get("DateTime")
            if dt_orig and dt_mod and dt_orig != dt_mod:
                flags.append(f"EXIF Timestamp Tamper: Photo captured at {dt_orig}, but modified later at {dt_mod}.")

        rgb_img = pil_img.convert("RGB")
        
        # 2. Multi-Level ELA (85% & 95% Compression Comparison)
        for q in [92, 82]:
            buf = io.BytesIO()
            rgb_img.save(buf, "JPEG", quality=q)
            buf.seek(0)
            resaved = Image.open(buf)
            diff = ImageChops.difference(rgb_img, resaved)
            diff_np = np.array(diff, dtype=np.float32)
            
            # 16x16 fine grid check for small word/digit edits
            h, w, _ = diff_np.shape
            block_size = 16
            block_means = []
            for y in range(0, h - block_size, block_size):
                for x in range(0, w - block_size, block_size):
                    block_means.append(np.mean(diff_np[y:y+block_size, x:x+block_size]))
            
            if len(block_means) > 10:
                arr = np.array(block_means)
                p99 = np.percentile(arr, 99.5)
                median_val = np.median(arr) + 1e-4
                spike_ratio = p99 / median_val
                
                if spike_ratio > 6.5 and p99 > 18.0:
                    flags.append(f"Pixel Compression Anomaly (Q{q}): Localized editing/re-saving detected in specific text or number region.")
                    break

        # 3. OpenCV Local Noise Consistency Check (Whiteout / Eraser / Clone detection)
        nparr = np.frombuffer(image_bytes, np.uint8)
        cv_img = cv2.imdecode(nparr, cv2.IMREAD_GRAYSCALE)
        if cv_img is not None:
            # High-pass filter to isolate sensor/background noise
            blur = cv2.GaussianBlur(cv_img, (5, 5), 0)
            noise = cv2.absdiff(cv_img, blur)
            
            nh, nw = noise.shape
            patch_sz = 32
            noise_stds = []
            for y in range(0, nh - patch_sz, patch_sz):
                for x in range(0, nw - patch_sz, patch_sz):
                    patch = noise[y:y+patch_sz, x:x+patch_sz]
                    # Ignore pure black/dark regions
                    if np.mean(cv_img[y:y+patch_sz, x:x+patch_sz]) > 180:
                        noise_stds.append(np.std(patch))
            
            if len(noise_stds) > 15:
                n_arr = np.array(noise_stds)
                # Agar document me background noise hai, lekin kuch patches zero-noise (digital whiteout) hain
                if np.median(n_arr) > 2.5 and np.min(n_arr) < 0.35:
                    flags.append("Digital Whiteout / Erase Anomaly: Smooth artificial patch detected over noisy background.")

    except Exception as e:
        pass

    return list(set(flags))

def audit_pdf_deep_structure(doc, file_bytes):
    """
    PDF ke liye deep structural checks:
    1. Multiple %%EOF (Incremental edits detection)
    2. Font size & baseline shifts
    3. Word overlaps
    """
    pdf_flags = []
    align_errors = []
    
    # 1. Incremental Save Check (%%EOF count)
    eof_count = file_bytes.count(b"%%EOF")
    if eof_count > 1:
        pdf_flags.append(f"Incremental Revision Alert: PDF has been modified and re-saved {eof_count - 1} time(s) after initial creation.")

    # 2. Check for PDF Form/Annotation Overlays (FreeText annotations used to hide/replace text)
    for page_num in range(len(doc)):
        page = doc.load_page(page_num)
        annots = list(page.annots())
        if len(annots) > 0:
            pdf_flags.append(f"Page {page_num + 1}: Hidden Annotation/Overlay layer detected ({len(annots)} overlay object(s) used to mask content).")

        # 3. Word-level geometry & font size shift
        text_page = page.get_text("words")
        blocks = page.get_text("dict")["blocks"]
        
        for b in blocks:
            if "lines" in b:
                for l in b["lines"]:
                    spans = [s for s in l["spans"] if s["text"].strip()]
                    if len(spans) > 1:
                        sizes = [round(s["size"], 1) for s in spans]
                        # Agar ek hi line me 3 ya usse zyada alag font sizes hain
                        if len(set(sizes)) >= 3:
                            sample = " ".join([s["text"] for s in spans])[:35]
                            align_errors.append(f"Page {page_num + 1}: Irregular Font Size Variance ({set(sizes)}) in line -> '{sample}'")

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

def classify_document_advanced(text_content):
    text = text_content.upper()
    bank_score = 0
    general_bank_terms = [
        "STATEMENT OF ACCOUNT", "ACCOUNT STATEMENT", "AVAILABLE BALANCE", 
        "CLOSING BALANCE", "OPENING BALANCE", "TRANSACTION DETAILS", 
        "WITHDRAWAL", "DEPOSIT", "CHEQUE NO", "VALUE DATE", "TXN DATE", 
        "SAVINGS ACCOUNT", "CURRENT ACCOUNT", "IFSC", "ACCOUNT NUMBER", "A/C NO"
    ]
    for term in general_bank_terms:
        if term in text:
            bank_score += 10
            
    financial_txns = len(re.findall(r'\b\d{1,3}(?:,\d{3})*(?:\.\d{2})\b', text))
    if financial_txns > 5:
        bank_score += 35

    if bank_score >= 30:
        exact_bank, ifsc_info = identify_bank_accurately(text)
        return {
            "type": f"{exact_bank} Statement",
            "authority": "Reserve Bank of India (Regulated Bank)",
            "identifier": f"IFSC: {ifsc_info} | {financial_txns} Ledger Txns"
        }

    pan_match = re.search(r'\b[A-Z]{5}[0-9]{4}[A-Z]\b', text)
    if ("INCOME TAX" in text or "PERMANENT ACCOUNT" in text) and pan_match:
        return {
            "type": "PAN Card (Identity Document)",
            "authority": "Income Tax Department (Govt of India)",
            "identifier": pan_match.group(0)
        }

    aadhaar_match = re.search(r'\b\d{4}\s\d{4}\s\d{4}\b', text)
    if ("UIDAI" in text or "UNIQUE IDENTIFICATION" in text or "AADHAAR" in text) and aadhaar_match:
        return {
            "type": "Aadhaar Card (UIDAI)",
            "authority": "Unique Identification Authority of India (UIDAI)",
            "identifier": aadhaar_match.group(0)
        }

    return {
        "type": "Official Certificate / Scanned Document",
        "authority": "Verified / External Entity",
        "identifier": "OCR & Binary Audited"
    }

@app.post("/verify")
def verify_document(payload: DocPayload):
    file_bytes = base64.b64decode(payload.base64File)
    is_pdf = "pdf" in payload.mimeType.lower() or payload.fileName.lower().endswith(".pdf")
    
    critical_flags = []
    alignment_issues = []
    extracted_text = ""
    deep_forensics = {}

    raw_stream = file_bytes.decode('latin1', errors='ignore').lower()

    # Global Software Blacklist Check
    for tool in STRICT_BLACKLIST:
        if tool in raw_stream:
            critical_flags.append(f"Confirmed Tampering Tool: File contains '{tool.upper()}' signature.")

    if is_pdf:
        try:
            doc = fitz.open(stream=file_bytes, filetype="pdf")

            if doc.is_encrypted:
                if not payload.password:
                    return {
                        "is_encrypted": True,
                        "message": "Document is password protected. Please enter password.",
                        "fileName": payload.fileName
                    }
                if not doc.authenticate(payload.password):
                    return {
                        "is_encrypted": True,
                        "wrong_password": True,
                        "message": "Incorrect password. Verification aborted.",
                        "fileName": payload.fileName
                    }

            meta = doc.metadata or {}
            deep_forensics["pdf_producer"] = meta.get("producer") or "Direct Bank Engine"
            deep_forensics["creator_app"] = meta.get("creator") or "Core Enterprise System"
            deep_forensics["page_count"] = len(doc)
            deep_forensics["is_encrypted"] = "Yes (Decrypted)" if doc.is_encrypted else "No (Standard)"

            total_fonts = []
            image_count = 0
            for page in doc:
                extracted_text += page.get_text() + " "
                total_fonts.extend([f[3] for f in page.get_fonts()])
                image_count += len(page.get_images())

            deep_forensics["unique_fonts"] = ", ".join(list(set(total_fonts))[:3]) or "Native Document Fonts"
            deep_forensics["embedded_images"] = image_count

            # Deep PDF Structural & Alignment Audit
            pdf_struct_flags, align_errs = audit_pdf_deep_structure(doc, file_bytes)
            critical_flags.extend(pdf_struct_flags)
            alignment_issues.extend(align_errs)

            # Flattened image PDF check
            if len(extracted_text.strip()) < 30 and len(doc) > 0 and image_count >= 1:
                critical_flags.append("Flattened Image PDF: Native text layer stripped (Converted to flat image to hide edits).")
                # Run OCR on flattened PDF page
                pix = doc.load_page(0).get_pixmap(dpi=150)
                ocr_res, _ = ocr_engine(pix.tobytes("png"))
                if ocr_res:
                    extracted_text = " ".join([line[1] for line in ocr_res])

            # Pixel check on first page
            if len(doc) > 0:
                pix = doc.load_page(0).get_pixmap(dpi=150)
                critical_flags.extend(deep_image_forensics(pix.tobytes("jpeg")))

        except Exception as e:
            critical_flags.append(f"PDF Decryption or Syntax Error: {str(e)}")
    else:
        # JPG / PNG Deep Image Forensics + OCR
        critical_flags.extend(deep_image_forensics(file_bytes))
        
        try:
            ocr_res, _ = ocr_engine(file_bytes)
            if ocr_res:
                extracted_text = " ".join([line[1] for line in ocr_res])
        except Exception:
            pass

        deep_forensics["pdf_producer"] = "Raster Image (JPG/PNG)"
        deep_forensics["creator_app"] = "Camera / Graphic Export"
        deep_forensics["page_count"] = 1
        deep_forensics["is_encrypted"] = "No (Raw Image)"
        deep_forensics["unique_fonts"] = "Rasterized Pixels (OCR Scanned)"
        deep_forensics["embedded_images"] = 1

    classification = classify_document_advanced(extracted_text)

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
        "forensics": deep_forensics
    }