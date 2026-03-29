from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api import ingest
from api import features
from api import classify
from api import entities
from api import playbook
from api import analyze

app = FastAPI(title="CRIB'S EYE API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ingest.router, prefix="/ingest", tags=["ingest"])
app.include_router(features.router, prefix="/features", tags=["features"])
app.include_router(classify.router, prefix="/classify", tags=["classify"])
app.include_router(entities.router, prefix="/api/v1/entities")
app.include_router(playbook.router, prefix="/playbook", tags=["playbook"])
app.include_router(analyze.router, prefix="/analyze", tags=["analyze"])


@app.get("/health")
async def health_check():
    return {"status": "ok"}

