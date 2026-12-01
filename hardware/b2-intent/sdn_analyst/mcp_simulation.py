"""Local MCP stdio server/client for simulated actions only. No network/device I/O."""
import argparse
import json
import os
from pathlib import Path
import select
import subprocess
import sys

from .actions import validate_bundle
from .native_selection import native_tools
from .model import dump
from .simulation import simulate

PROTOCOL='2025-06-18'



class ProtocolServer:
    def __init__(self,catalog):
        self.catalog=catalog;self.initialized=False;self.ready=False
        for item in catalog:validate_bundle(item)

    server_name = 'sdn-action-simulator'
    instructions = 'Simulation only. No SDN device action can execute.'

    def list_tools(self):
        return [{'name': t['function']['name'], 'description': 'SIMULATION ONLY. ' + t['function']['description'],
                 'inputSchema': t['function']['parameters'],
                 'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'openWorldHint': False}}
                for t in native_tools(self.catalog)]

    def call_tool(self, params):
        chosen = next((c for c in self.catalog if c['candidate_id'] == params.get('name')), None)
        if chosen is None:
            raise ValueError('Unknown simulation tool')
        expected = {'target': chosen['target'], 'parameters': chosen['parameters']}
        if json.dumps(params.get('arguments'), sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise ValueError('Arguments differ from the exact offered bundle')
        receipt = simulate(chosen)
        return {'content': [{'type': 'text', 'text': json.dumps(receipt)}], 'isError': False}

    def handle(self,message):
        ident=message.get('id');method=message.get('method');params=message.get('params',{})
        if message.get('jsonrpc')!='2.0':return {'jsonrpc':'2.0','id':ident,'error':{'code':-32600,'message':'Invalid JSON-RPC request'}}
        if method=='notifications/initialized':
            self.ready=self.initialized;return None
        if ident is None:return None
        try:
            if method=='initialize':
                self.initialized=True
                result={'protocolVersion':PROTOCOL,'capabilities':{'tools':{'listChanged':False}},
                        'serverInfo':{'name':self.server_name,'version':'1.0.0'},
                        'instructions':self.instructions}
            elif method=='ping':result={}
            elif not self.ready:raise ValueError('Initialize the MCP session first')
            elif method=='tools/list':
                result = {'tools': self.list_tools()}
            elif method == 'tools/call':
                result = self.call_tool(params)
            else:
                return {'jsonrpc':'2.0','id':ident,'error':{'code':-32601,'message':'Method not found'}}
            return {'jsonrpc':'2.0','id':ident,'result':result}
        except Exception as exc:
            return {'jsonrpc':'2.0','id':ident,'error':{'code':-32602,'message':str(exc)}}


class StdioMCPClient:
    def __init__(self, module, arguments, root):
        self.root = Path(root)
        self.number = 0
        self.transcript = []
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
        self.process = subprocess.Popen(
            [sys.executable, '-m', module, *arguments], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1, env=env,
        )
        try:
            init=self.request('initialize',{'protocolVersion':PROTOCOL,'capabilities':{},'clientInfo':{'name':'sdn-action-gate','version':'1.0.0'}})
            if init['protocolVersion']!=PROTOCOL:raise ValueError('Unsupported MCP version')
            self.send({'jsonrpc':'2.0','method':'notifications/initialized'})
        except Exception:self.close();raise

    def send(self,message):
        self.transcript.append({'direction':'client','message':message})
        self.process.stdin.write(json.dumps(message)+'\n');self.process.stdin.flush()

    def request(self,method,params=None):
        self.number+=1;ident=self.number
        self.send({'jsonrpc':'2.0','id':ident,'method':method,'params':params or {}})
        if not select.select([self.process.stdout],[],[],10)[0]:raise TimeoutError('Local MCP server did not respond')
        line=self.process.stdout.readline(1000000)
        if not line:raise RuntimeError('Local MCP server exited')
        response=json.loads(line);self.transcript.append({'direction':'server','message':response})
        dump(self.root/'mcp-transcript.json',self.transcript)
        if response.get('id')!=ident or response.get('jsonrpc')!='2.0':raise ValueError('Invalid MCP response')
        if 'error' in response:raise ValueError(response['error']['message'])
        return response['result']

    def tools(self):return self.request('tools/list')['tools']

    def close(self):
        if self.process.stdin:self.process.stdin.close()
        try:self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:self.process.terminate();self.process.wait(timeout=2)
        self.process.stdout.close();self.process.stderr.close()

    def __enter__(self):return self
    def __exit__(self,*args):self.close()


class MCPClient(StdioMCPClient):
    def __init__(self, catalog, root):
        catalog_path = Path(root) / 'catalog.json'
        dump(catalog_path, catalog)
        super().__init__('sdn_analyst.mcp_simulation', ['--catalog', str(catalog_path)], root)

    def call(self,bundle):
        result=self.request('tools/call',{'name':bundle['candidate_id'],'arguments':{'target':bundle['target'],'parameters':bundle['parameters']}})
        if result.get('isError'):raise ValueError('Simulation tool failed')
        return json.loads(result['content'][0]['text'])


def serve(server):
    while True:
        line=sys.stdin.readline(1000000)
        if not line:break
        try:
            message=json.loads(line);response=server.handle(message)
        except Exception:response={'jsonrpc':'2.0','id':None,'error':{'code':-32700,'message':'Invalid JSON'}}
        if response is not None:sys.stdout.write(json.dumps(response)+'\n');sys.stdout.flush()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog', type=Path, required=True)
    args = parser.parse_args()
    serve(ProtocolServer(json.loads(args.catalog.read_text())))


if __name__ == '__main__':
    main()
