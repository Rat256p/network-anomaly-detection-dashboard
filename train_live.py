import json
from pathlib import Path
import joblib, pandas as pd, numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
from xgboost import XGBClassifier
from backend.core.config import DATA_DIR, MODEL_DIR
from backend.ml.live_features import LIVE_FEATURES, LIVE_NUMERIC, LIVE_CATEGORICAL

def main():
    MODEL_DIR.mkdir(exist_ok=True)
    tr=pd.read_csv(DATA_DIR/"UNSW_NB15_training-set.csv")
    te=pd.read_csv(DATA_DIR/"UNSW_NB15_testing-set.csv")
    Xtr=tr[LIVE_FEATURES].copy(); Xte=te[LIVE_FEATURES].copy()
    ytr=tr.label.astype(int); yte=te.label.astype(int)
    numeric=Pipeline([("impute",SimpleImputer(strategy="median")),("scale",StandardScaler())])
    cat=Pipeline([("impute",SimpleImputer(strategy="most_frequent")),("onehot",OneHotEncoder(handle_unknown="ignore"))])
    prep=ColumnTransformer([("num",numeric,LIVE_NUMERIC),("cat",cat,LIVE_CATEGORICAL)])
    Xt=prep.fit_transform(Xtr); Xv=prep.transform(Xte)
    joblib.dump(prep, MODEL_DIR/"live_preprocessor.joblib")
    rf=RandomForestClassifier(n_estimators=180,max_depth=18,n_jobs=-1,class_weight="balanced",random_state=42)
    xgb=XGBClassifier(n_estimators=220,max_depth=8,learning_rate=.08,subsample=.85,colsample_bytree=.85,eval_metric="logloss",n_jobs=4,random_state=42)
    iso=IsolationForest(n_estimators=220,contamination=0.15,random_state=42,n_jobs=-1)
    results={}
    for name,model in [("random_forest",rf),("xgboost",xgb)]:
        model.fit(Xt,ytr); pred=model.predict(Xv); prob=model.predict_proba(Xv)[:,1]
        results[name]={"accuracy":accuracy_score(yte,pred),"precision":precision_score(yte,pred,zero_division=0),"recall":recall_score(yte,pred,zero_division=0),"f1":f1_score(yte,pred,zero_division=0),"roc_auc":roc_auc_score(yte,prob),"confusion_matrix":confusion_matrix(yte,pred).tolist()}
        joblib.dump(model, MODEL_DIR/f"live_{name}.joblib")
    # fit IF on normal training flows only for a meaningful anomaly baseline
    iso.fit(Xt[ytr.values==0]); raw=iso.predict(Xv); pred=np.where(raw==-1,1,0)
    results["isolation_forest"]={"accuracy":accuracy_score(yte,pred),"precision":precision_score(yte,pred,zero_division=0),"recall":recall_score(yte,pred,zero_division=0),"f1":f1_score(yte,pred,zero_division=0),"confusion_matrix":confusion_matrix(yte,pred).tolist()}
    joblib.dump(iso,MODEL_DIR/"live_isolation_forest.joblib")
    (MODEL_DIR/"live_metrics.json").write_text(json.dumps({"feature_schema":LIVE_FEATURES,"training_rows":len(tr),"testing_rows":len(te),"results":results},indent=2))
    print(json.dumps(results,indent=2))
if __name__=="__main__": main()
