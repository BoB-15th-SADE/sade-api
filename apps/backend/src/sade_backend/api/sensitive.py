"""Dashboard reads over existing scanner/classifier tables. No storage or worker changes."""
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query
from pydantic import ValidationError
from sade_backend.management_models import (AnalysesView, AnalysisDetailView, SensitiveCatalogView)
from sade_backend import problems
from sade_common import db

router = APIRouter(prefix="/api/v1")


# GET, PUT /rules/sensitive moved to api/policy.py (Data Types, contract v0 11-09).


@router.get("/sensitive/analyses", response_model=AnalysesView)
def list_analyses(limit: int = Query(30,ge=1,le=100)):
    with db.connect() as conn:
        rows = conn.execute("""SELECT id,rule_version,created_at,
            analysis->'report'->>'status',
            CASE target_type WHEN 'code_inventory' THEN 'code' WHEN 'openapi_spec' THEN 'spec' END,
            CASE WHEN jsonb_typeof(analysis->'report'->'fields')='array'
                 THEN jsonb_array_length(analysis->'report'->'fields') END
            FROM staging.sensitive_result ORDER BY created_at DESC,id DESC LIMIT %s""",(limit,)).fetchall()
    keys=("id","rule_version","created_at","status","source","field_count")
    return {"items":[{**dict(zip(keys,row)),"id":str(row[0])} for row in rows]}


@router.get("/sensitive/catalog", response_model=SensitiveCatalogView)
def sensitive_catalog(source: str = ""):
    if source not in ("", "code", "spec"):
        raise HTTPException(422, "Invalid analysis source")
    # Input/result association is not agreed. No inferred links or fake counts.
    return {"integration_pending": True}


@router.get("/sensitive/analyses/{analysis_id}", response_model=AnalysisDetailView, responses=problems.responses(404, 409))
def get_analysis(analysis_id:UUID, state:str="", type_id:str="", q:str=Query("",max_length=128),
                 service:str="", method:str|None=None, path:str|None=None, exact_api:bool=False,
                 offset:int=Query(0,ge=0),limit:int=Query(100,ge=1,le=500)):
    if state not in ("","detected","no_match","unresolved","excluded"):
        raise HTTPException(422,"Invalid classification state")
    with db.connect() as conn:
        row = conn.execute("""SELECT (analysis->'report')-'fields' || jsonb_build_object('source',
            CASE target_type WHEN 'code_inventory' THEN 'code' WHEN 'openapi_spec' THEN 'spec' END),rule_version,
            jsonb_typeof(analysis->'report'->'fields') FROM staging.sensitive_result WHERE id=%s""",
                           (analysis_id,)).fetchone()
        if row is None:
            raise HTTPException(404,"Analysis not found")
        if row[2] != "array":
            raise HTTPException(409,"Stored analysis fields are incomplete; cannot display this result")
        where = """r.id=%s AND (%s='' OR f->>'state'=%s)
          AND (%s='' OR EXISTS (SELECT 1 FROM jsonb_array_elements(f->'matches') m
              WHERE m->>'type_id'=%s AND (%s<>'detected' OR m->'excluded' IS DISTINCT FROM 'true'::jsonb)))
          AND (%s='' OR (f->'target')::text ILIKE %s ESCAPE '!')
          AND (%s='' OR f->'target'->'api'->>'service'=%s)
          AND (NOT %s OR f->'target'->'api'->>'method' IS NOT DISTINCT FROM %s::text)
          AND (NOT %s OR f->'target'->'api'->>'path' IS NOT DISTINCT FROM %s::text)"""
        literal_q = q.replace("!","!!").replace("%","!%").replace("_","!_")
        args=(analysis_id,state,state,type_id,type_id,state,q,"%"+literal_q+"%",service,service,
              exact_api or method is not None,method,exact_api or path is not None,path)
        sql=""" FROM staging.sensitive_result r CROSS JOIN LATERAL
            jsonb_array_elements(r.analysis->'report'->'fields') WITH ORDINALITY AS fields(f,n) WHERE """+where
        total=conn.execute("SELECT count(*)"+sql,args).fetchone()[0]
        fields=[r[0] for r in conn.execute("SELECT f"+sql+" ORDER BY n LIMIT %s OFFSET %s",(*args,limit,offset))]
    try:
        return AnalysisDetailView.model_validate({"id":str(analysis_id),"report":row[0],"rule_version":row[1],
            "items":fields,"total":total,"offset":offset,"limit":limit})
    except ValidationError:
        # Do not hide missing evidence as a successful empty result.
        raise HTTPException(409,"Stored analysis evidence is incomplete; cannot display this result") from None
