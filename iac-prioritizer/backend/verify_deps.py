import importlib.metadata
import fastapi
import uvicorn
import checkov
import xgboost
import sklearn
import pandas
import numpy
import pytest
import httpx

def main():
    print("--- BACKEND DEPENDENCY VERIFICATION ---")
    print(f"Checkov:      {importlib.metadata.version('checkov')}")
    print(f"FastAPI:      {fastapi.__version__}")
    print(f"Uvicorn:      {uvicorn.__version__}")
    print(f"XGBoost:      {xgboost.__version__}")
    print(f"Scikit-learn: {sklearn.__version__}")
    print(f"Pandas:       {pandas.__version__}")
    print(f"NumPy:        {numpy.__version__}")
    print(f"Pytest:       {pytest.__version__}")
    print(f"HTTPX:        {httpx.__version__}")
    print("---------------------------------------")
    print("STATUS: ALL DEPENDENCIES VERIFIED OK")

if __name__ == "__main__":
    main()
