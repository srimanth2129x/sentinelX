"""Sensor API contracts and schemas (Stage 0 baseline compatibility)."""

from typing import List, Optional
from pydantic import BaseModel, Field


class SensorRegistrationRequest(BaseModel):
    """Schema for sensor registration (POST /api/sensor/register)."""
    device_id: str = Field(..., description="Unique device identifier")
    hostname: str = Field(default="Unknown Host", description="Hostname of the monitored machine")
    source_ip: Optional[str] = Field(default=None, description="Client-reported source IP address")
    ip_address: Optional[str] = Field(default=None, description="Alternate IP address field accepted by legacy backend")
    os: str = Field(default="Windows", description="Operating system")


class SensorRegistrationResponse(BaseModel):
    """Response schema for sensor registration (201 new, 200 existing, 403 revoked)."""
    status: str = Field(..., description="Authorization status: AUTHORIZED, PENDING, or REVOKED")
    device_id: str = Field(..., description="Registered device identifier")
    registered: bool = Field(default=True, description="Registration acknowledgement flag")
    token: Optional[str] = Field(default=None, description="Issued sensor token (new device or missing hash)")
    message: Optional[str] = Field(default=None, description="Status message (present on 201 new registration)")


class NormalizedEventPayload(BaseModel):
    """Flat normalized Windows Security/Sysmon event schema emitted by windows_sensor.py."""
    timestamp: Optional[str] = Field(default=None, description="Event generation timestamp (ISO8601)")
    event_timestamp: Optional[str] = Field(default=None, description="Normalized event timestamp (ISO8601)")
    channel: str = Field(default="Security", description="Windows Event Log channel")
    source: Optional[str] = Field(default=None, description="Event source (e.g. Security or Sysmon)")
    event_id: int = Field(..., description="Windows Event ID (e.g. 4624, 4688, 1, 3)")
    record_id: Optional[int] = Field(default=None, description="Event record sequence ID")
    event_type: Optional[str] = Field(default=None, description="Classified event type (e.g. logon, process_creation)")
    hostname: Optional[str] = Field(default=None, description="Endpoint hostname")
    computer: Optional[str] = Field(default=None, description="Endpoint computer name")
    device_id: str = Field(..., description="Device identifier submitting the event")
    username: Optional[str] = Field(default=None, description="Account username")
    process_name: Optional[str] = Field(default=None, description="Process executable name or path")
    command_line: Optional[str] = Field(default=None, description="Process command line arguments")
    source_ip: Optional[str] = Field(default=None, description="Endpoint local IP address")
    transport: Optional[str] = Field(default=None, description="Transport mode (e.g. DIRECT, PRIVATE_NETWORK, GOOGLE_DRIVE)")


class EventBatchIngestRequest(BaseModel):
    """Offline/relay batch ingestion request schema (POST /api/events/batch)."""
    batch_id: str = Field(..., description="Client batch identifier for deduplication")
    device_id: str = Field(..., description="Device identifier submitting the batch")
    transport: Optional[str] = Field(default="DIRECT", description="Transport mode (open ambiguity: sensor sends DIRECT, legacy backend defaults to GOOGLE_DRIVE)")
    events: List[NormalizedEventPayload] = Field(..., description="List of flat normalized events")


class EventBatchIngestResponse(BaseModel):
    """Offline/relay batch ingestion response schema (201 processed, 200 duplicate_ignored)."""
    status: str = Field(..., description="Batch status: processed (201) or duplicate_ignored (200)")
    batch_id: str = Field(..., description="Batch identifier")
    processed_events: Optional[int] = Field(default=None, description="Number of newly processed events")
    duplicate_events: Optional[int] = Field(default=None, description="Number of duplicate events skipped")
    total_events: Optional[int] = Field(default=None, description="Total events received in the batch")
    message: Optional[str] = Field(default=None, description="Informational message (present on duplicate_ignored)")
