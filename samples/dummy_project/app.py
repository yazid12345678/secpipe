import os, pickle, subprocess, yaml, requests
from flask import Flask, request

app = Flask(__name__)

@app.route("/calc")
def calc():
    return str(eval(request.args["expr"]))

@app.route("/ping")
def ping():
    os.system("ping -c 1 " + request.args["host"])
    subprocess.call("ls " + request.args["d"], shell=True)
    return "ok"

def load(blob, cfg):
    data = pickle.loads(blob)
    conf = yaml.load(cfg)
    requests.get("https://api.example.org", verify=False)
    return data, conf

if __name__ == "__main__":
    app.run(debug=True)
