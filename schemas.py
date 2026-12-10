from typing import Optional, Any
from pydantic import BaseModel, Field

class Login(BaseModel): username:str; password:str
class DetectRequest(BaseModel): features:dict[str,Any]; model_name:str="xgboost"
class CaptureRequest(BaseModel): interface:Optional[str]=None
class EventOut(BaseModel): id:int; source:str; source_ip:Optional[str]=None; destination_ip:Optional[str]=None; prediction:Optional[str]=None; risk_level:Optional[str]=None; model_name:Optional[str]=None
class SiteInspectRequest(BaseModel): url:str; model_name:str="xgboost"
