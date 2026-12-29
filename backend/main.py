import os
import csv
import json
import sqlite3
from contextlib import closing
from fastapi import FastAPI, Request, HTTPException
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.concurrency import run_in_threadpool
from .parser import parse, normalize, LIMIT
from .engine import ROOT, analyze

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
PUBLIC_HOST = os.getenv('REDTRACE_HOST')
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1','localhost'] + ([PUBLIC_HOST] if PUBLIC_HOST else []))
STORE = os.getenv('REDTRACE_STORE') == '1'
DB = ROOT/'data/latest.db'


@app.middleware('http')
async def protect(request: Request, call_next):
    origin = request.headers.get('origin')
    if origin and origin != str(request.base_url).rstrip('/'):
        from fastapi.responses import Response
        return Response(status_code=403)
    response = await call_next(request)
    response.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
        'Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"})
    return response


def latest(report=None):
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute('CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY, body TEXT)')
        if report is not None:
            db.execute('INSERT OR REPLACE INTO reports VALUES(1,?)',(json.dumps(report),))
            return report
        row = db.execute('SELECT body FROM reports WHERE id=1').fetchone()
        return json.loads(row[0]) if row else None


def sample():
    return dict(filename='otrf-day1.json', **analyze(parse((ROOT/'samples/otrf-day1.json').read_bytes(),'json')))


@app.get('/api/latest')
def current():
    report = latest() if STORE else None
    if not report:
        return None
    return dict(filename=report['filename'], **analyze([normalize(e['raw']) for e in report['events']]))


def process(data, filename, ext):
    try:
        report = analyze(parse(data,ext))
    except (ValueError, TypeError, OverflowError, RecursionError, csv.Error):
        raise HTTPException(422,'Check UTF-8 encoding, EventID and timestamps on every row (5,000 events maximum).')
    result = dict(filename=filename, **report)
    return latest(result) if STORE else result


@app.post('/api/upload')
async def upload(request: Request, filename: str):
    ext = filename.rsplit('.',1)[-1].lower()
    types = {'csv':'text/csv','json':'application/json'}
    if len(filename)>200 or '.' not in filename or request.headers.get('content-type') != types.get(ext,'invalid') or ext not in types:
        raise HTTPException(415,'Choose a JSON or CSV file.')
    data = bytearray()
    async for chunk in request.stream():
        if len(data)+len(chunk)>LIMIT:
            raise HTTPException(413,'Maximum size 5 MiB.')
        data.extend(chunk)
    return await run_in_threadpool(process,bytes(data),filename,ext)


app.mount('/', StaticFiles(directory=ROOT/'web/dist',html=True,check_dir=False))
