from __future__ import annotations

from pydantic import BaseModel, Field


class AssistantChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    task_id: str | None = None


class AssistantReference(BaseModel):
    label: str
    value: str


class AssistantChatResponse(BaseModel):
    answer: str
    mode: str
    model: str = ""
    references: list[AssistantReference] = Field(default_factory=list)
    suggestions: list[str] = Field(default_factory=list)
