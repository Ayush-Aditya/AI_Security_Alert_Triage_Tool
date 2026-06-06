from fastapi import APIRouter, HTTPException
from app.engine.playbooks import get_all_playbooks, get_playbook
from app.models.schemas import PlaybookOut

router = APIRouter(prefix="/api/v1/playbooks", tags=["playbooks"])


@router.get("")
async def list_playbooks():
    return get_all_playbooks()


@router.get("/{owasp_category}")
async def get_playbook_by_category(owasp_category: str):
    pb = get_playbook(owasp_category)
    if pb is None:
        raise HTTPException(status_code=404, detail="playbook not found")
    return pb
