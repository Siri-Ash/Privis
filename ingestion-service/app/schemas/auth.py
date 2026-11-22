"""Pydantic schemas for User Authentication and Collector Provisioning."""

from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, ConfigDict, Field


class UserRegisterRequest(BaseModel):
    """Schema for registering a new user and creating their unique tenant."""
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=150, description="User email (unique)")
    password: str = Field(..., min_length=6, max_length=100, description="Password (min 6 characters)")
    company_name: str = Field(..., min_length=2, max_length=100, description="Tenant / Organization name")
    full_name: Optional[str] = Field(None, max_length=100)
    region: Optional[str] = Field(default="ap-south-1", max_length=50, description="SaaS data residency region")


class UserLoginRequest(BaseModel):
    """Schema for logging into the platform."""
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=150)
    password: str = Field(..., min_length=1)


class UserLoginResponse(BaseModel):
    """Returned upon successful login."""
    access_token: str
    token_type: str = "Bearer"
    user_id: str
    email: str
    tenant_id: str
    company_name: str


class UserProfileResponse(BaseModel):
    """Logged in user's profile and tenant details."""
    user_id: str
    email: str
    full_name: Optional[str]
    tenant_id: str
    company_name: str
    region: str
    total_collectors: int


class CreateCollectorRequest(BaseModel):
    """Schema for creating a new collector under the logged-in user's tenant."""
    model_config = ConfigDict(extra="forbid")

    collector_name: str = Field(..., min_length=2, max_length=100, description="e.g. Mumbai DC Node 01")
    region: Optional[str] = Field(default="ap-south-1", max_length=50, description="Collector physical region")


class CreateCollectorResponse(BaseModel):
    """Returned when a new collector is provisioned with its copy-paste install info."""
    collector_id: str
    collector_name: str
    tenant_id: str
    tenant_name: str
    region: str
    api_key: str
    install_snippet: dict
    instructions: str


class CollectorSummary(BaseModel):
    """Summary of a collector belonging to the user's tenant."""
    id: str
    collector_name: str
    region: str
    status: str
    version: str
    last_seen: Optional[datetime]
    is_active: bool
