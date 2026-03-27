from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api import ingest

app = FastAPI(title="CRIB'S EYE API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ingest.router, prefix="/ingest", tags=["ingest"])


@app.get("/health")
async def health_check():
    return {"status": "ok"}
