from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from backend.api.routes import router
from backend.db.database import SessionLocal, Base, engine
from backend.db.models import User
from backend.core.security import hash_password

Base.metadata.create_all(bind=engine)
db=SessionLocal()
if not db.query(User).filter(User.username=="admin").first():
    db.add(User(username="admin",password_hash=hash_password("admin123"),role="ADMIN")); db.commit()
db.close()
app=FastAPI(title="AI Network Anomaly Detection",version="2.0.0")
app.add_middleware(CORSMiddleware,allow_origins=["http://localhost:5173","http://localhost:3000"],allow_credentials=True,allow_methods=["*"],allow_headers=["*"])
app.include_router(router)
@app.get('/api/health')
def health(): return {"status":"ok","live_capture":"available","message":"Use Npcap + administrator privileges on Windows for live capture"}
