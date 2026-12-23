"""RapidOCR engine for nutrition label photos (PaddleOCR PP-OCRv5 models on onnxruntime).

Kept apart from app.py so the Docker build can download the models without importing
the whole app: `python -c "import ocr_models; ocr_models.warm_up()"`.
"""


import os

# onnxruntime otherwise starts one thread per core it can see; in a Railway container that
# is the host's core count, shared with other tenants and with the second gunicorn worker.
OCR_THREADS = int(os.environ.get("OCR_THREADS", "2"))


def build_engine():
    from rapidocr import LangRec, ModelType, OCRVersion, RapidOCR

    return RapidOCR(params={
        "EngineConfig.onnxruntime.intra_op_num_threads": OCR_THREADS,
        "EngineConfig.onnxruntime.inter_op_num_threads": 1,
        "Det.ocr_version": OCRVersion.PPOCRV5,
        "Det.model_type": ModelType.MOBILE,
        "Rec.ocr_version": OCRVersion.PPOCRV5,
        "Rec.model_type": ModelType.MOBILE,
        # Its alphabet also holds Latin letters, so Albanian/English/Serbian Latin rows read too.
        "Rec.lang_type": LangRec.CYRILLIC,
        "Global.log_level": "error",
    })


def warm_up():
    """Run once on a tiny image: RapidOCR downloads each model the first time it is used."""
    import numpy as np

    engine = build_engine()
    image = np.full((64, 256, 3), 255, dtype=np.uint8)
    image[24:40, 20:236] = 0
    engine(image)


if __name__ == "__main__":
    warm_up()
