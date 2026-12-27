from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, Query, Response, status
from sqlalchemy import text, select
from sqlalchemy.orm import Session
from database import engine, Base, get_db
from models import Asset, Vulnerability
import schemas
import models



# Create tables if they don't exist yet (we'll switch to Alembic later for migrations)
Base.metadata.create_all(bind=engine)

app = FastAPI(title="PatchPulse API", version="0.1.0")
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def read_root():
    return {"status": "ok", "service": "PatchPulse Backend"}


@app.get("/health/db")
def check_db_health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        return {"status": "ok", "database": "connected"}
    except Exception as e:
        raise HTTPException(
            status_code=500, detail=f"Database connection failed: {e}"
        )


@app.post("/assets", response_model=schemas.AssetRead, status_code=201)
def create_asset(payload: schemas.AssetCreate, db: Session = Depends(get_db)):
    existing = db.scalar(select(Asset).where(Asset.hostname == payload.hostname))
    if existing:
        raise HTTPException(status_code=409, detail="Asset with this hostname already exists")

    asset = Asset(**payload.model_dump())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


@app.get("/assets", response_model=list[schemas.AssetRead])
def list_assets(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    criticality: str | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
):
    stmt = select(Asset)
    if criticality:
        stmt = stmt.where(Asset.criticality == criticality)
    if status:
        stmt = stmt.where(Asset.status == status)
    stmt = stmt.offset(skip).limit(limit)
    return list(db.scalars(stmt).all())

@app.patch("/assets/{asset_id}", response_model=schemas.AssetRead)
def update_asset(asset_id: int, update_data: schemas.AssetUpdate, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    for field, value in update_data.model_dump(exclude_unset=True).items():
        setattr(asset, field, value)

    if hasattr(asset, "updated_at"):
        asset.updated_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(asset)
    return asset



@app.delete("/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(asset_id: int, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Asset not found",
        )

    db.delete(asset)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

@app.get("/assets/{asset_id}", response_model=schemas.AssetRead)
def get_asset(asset_id: int, db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset


@app.patch("/assets/{asset_id}", response_model=schemas.AssetRead)
def update_asset(asset_id: int, payload: schemas.AssetUpdate, db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(asset, field, value)
    asset.last_seen = datetime.now(timezone.utc)

    db.commit()
    db.refresh(asset)
    return asset


@app.get("/vulnerabilities/", response_model=list[schemas.VulnerabilityRead])
def get_vulnerabilities(asset_id: int | None = None, db: Session = Depends(get_db)):
    query = db.query(Vulnerability)
    if asset_id is not None:
        query = query.filter(Vulnerability.asset_id == asset_id)
    return query.all()

@app.post(
    "/vulnerabilities",
    response_model=schemas.VulnerabilityRead,
    status_code=status.HTTP_201_CREATED,
)
def create_vulnerability(
        vuln: schemas.VulnerabilityCreate,
        db: Session = Depends(get_db),
):
    db_asset = (
        db.query(models.Asset)
        .filter(models.Asset.id == vuln.asset_id)
        .first()
    )
    if not db_asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    db_vuln = models.Vulnerability(**vuln.model_dump())
    db.add(db_vuln)
    db.commit()
    db.refresh(db_vuln)
    return db_vuln

@app.get("/vulnerabilities", response_model=list[schemas.VulnerabilityRead])
def read_vulnerabilities(skip: int=0, limit: int = 100, db: Session = Depends(get_db)):
    return db.query(models.Vulnerability).offset(skip).limit(limit).all()

@app.patch("/vulnerabilities/{vuln_id}",
    response_model=schemas.VulnerabilityRead,
)
def update_vulnerability(
        vuln_id: int,
        vuln_update: schemas.VulnerabilityUpdate,
        db: Session = Depends(get_db),
):
    db_vuln = (
        db.query(models.Vulnerability)
        .filter(models.Vulnerability.id == vuln_id)
        .first()
    )
    if not db_vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    update_data = vuln_update.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(db_vuln, key, value)

    if update_data.get("patch_status") == "patched":
        db_vuln.resolved_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(db_vuln)
    return db_vuln

@app.delete("/vulnerabilities/{vulnerability_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_vulnerability(vulnerability_id: int, db: Session = Depends(get_db)):
    db_vuln = (
        db.query(models.Vulnerability)
        .filter(models.Vulnerability.id == vulnerability_id)
        .first()
    )
    if not db_vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    db.delete(db_vuln)
    db.commit()
    return None