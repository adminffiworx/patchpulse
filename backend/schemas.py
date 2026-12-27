from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class AssetBase(BaseModel):
    hostname: str = Field(..., max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    asset_type: str = Field(default="server", max_length=50)
    os_name: str | None = Field(default=None, max_length=100)
    os_version: str | None = Field(default=None, max_length=50)
    owner_agency: str | None = Field(default=None, max_length=150)
    criticality: str = Field(default="medium", max_length=20)
    status: str = Field(default="active", max_length=30)
    notes: str | None = None


class AssetCreate(AssetBase):
    model_config = ConfigDict(extra="forbid")


class AssetUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str | None = None
    ip_address: str | None = None
    asset_type: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    criticality: str | None = None
    status: str | None = None
    notes: str | None = None

class AssetRead(AssetBase):
    id: int
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class VulnerabilityBase(BaseModel):
    asset_id: int
    cve_id: str = Field(..., max_length=50)
    title: str = Field(..., max_length=255)
    cvss_score: float | int | None = Field(default=None, ge=0.0, le=10.0)
    severity: str = Field(default="medium", max_length=20)
    patch_status: str = Field(default="open", max_length=30)
    description: str | None = None


class VulnerabilityCreate(VulnerabilityBase):
    pass


class VulnerabilityUpdate(BaseModel):
    status: str | None = None
    cve_id: str | None = Field(default=None, max_length=50)
    title: str | None = Field(default=None, max_length=255)
    cvss_score: float | int | None = Field(default=None, ge=0.0, le=10.0)
    severity: str | None = Field(default=None, max_length=20)
    patch_status: str | None = Field(default=None, max_length=30)
    description: str | None = None


class VulnerabilityRead(VulnerabilityBase):
    id: int
    detected_at: datetime

    model_config = ConfigDict(from_attributes=True)


