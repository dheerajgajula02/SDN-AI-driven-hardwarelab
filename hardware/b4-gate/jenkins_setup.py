#!/usr/bin/env python3
"""Create/update the Jenkins folder `sdn-hardware`, its two VM credentials and
the `flow-validation` pipeline job from ./Jenkinsfile.

Runs on Boulder with the user's Jenkins API token (/etc/netman/jenkins-api.env,
read only). VM credentials arrive on stdin as JSON and are stored as
folder-scoped Jenkins credentials. Touches nothing outside `sdn-hardware`.
"""
import json
import sys
from pathlib import Path
from xml.sax.saxutils import escape

import requests

HERE = Path(__file__).resolve().parent
FOLDER = 'sdn-hardware'
JOB = 'flow-validation'


def jenkins():
    env = {}
    for line in Path('/etc/netman/jenkins-api.env').read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            k, v = line.split('=', 1)
            env[k.strip()] = v.strip().strip('\'"')
    return env.get('JENKINS_URL', 'http://localhost:8080').rstrip('/'), (env['JENKINS_USER'], env['JENKINS_TOKEN'])


def main():
    creds = json.loads(sys.stdin.read())
    base, auth = jenkins()
    s = requests.Session()
    s.auth = auth
    xml = {'Content-Type': 'application/xml'}

    folder = '%s/job/%s' % (base, FOLDER)
    if s.get(folder + '/api/json', timeout=15).status_code == 404:
        folder_xml = ('<?xml version="1.1" encoding="UTF-8"?>'
                      '<com.cloudbees.hudson.plugins.folder.Folder plugin="cloudbees-folder">'
                      '<description>SDN hardware lab B4 gate</description><properties/>'
                      '<folderViews class="com.cloudbees.hudson.plugins.folder.views.DefaultFolderViewHolder"><views>'
                      '<hudson.model.AllView><owner class="com.cloudbees.hudson.plugins.folder.Folder" reference="../../../.."/>'
                      '<name>All</name><filterExecutors>false</filterExecutors><filterQueue>false</filterQueue>'
                      '<properties class="hudson.model.View$PropertyImpl"/></hudson.model.AllView></views>'
                      '<tabBar class="hudson.views.DefaultViewsTabBar"/></folderViews><healthMetrics/>'
                      '<icon class="com.cloudbees.hudson.plugins.folder.icons.StockFolderIcon"/>'
                      '</com.cloudbees.hudson.plugins.folder.Folder>')
        r = s.post(base + '/createItem', params={'name': FOLDER}, data=folder_xml.encode(), headers=xml, timeout=15)
        print('folder create', r.status_code)
        r.raise_for_status()
    s.post(folder + '/submitDescription', data={'description': 'SDN hardware lab (Lab 9) B4 DevOps gate: candidate OpenFlow changes are '
                                                'validated on the SDN virtual-lab VMs before hardware. Independent of Advanced Netman jobs.'},
           timeout=15)

    store = folder + '/credentials/store/folder/domain/_'
    for cid, key, desc in (('sdnb4-mininet', 'mininet', 'mininet-ofm SSH/sudo (B4 gate)'),
                           ('sdnb4-controller', 'controller', 'sdn-controllers SSH (B4 gate)')):
        body = ('<com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>'
                '<scope>GLOBAL</scope><id>%s</id><description>%s</description><username>%s</username>'
                '<password>%s</password></com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>'
                % (cid, escape(desc), escape(creds[key]['username']), escape(creds[key]['password'])))
        if s.get('%s/credential/%s/api/json' % (store, cid), timeout=15).status_code == 200:
            r = s.post('%s/credential/%s/config.xml' % (store, cid), data=body, headers=xml, timeout=15)
        else:
            r = s.post(store + '/createCredentials', data=body, headers=xml, timeout=15)
        print('credential', cid, r.status_code)
        r.raise_for_status()

    script = (HERE / 'Jenkinsfile').read_text()
    config = ('<?xml version="1.1" encoding="UTF-8"?>\n<flow-definition plugin="workflow-job">'
              '<description>B4 gate: validate a candidate OpenFlow change in the virtual NSOT topology '
              '(Mininet + Ryu on the SDN virtual-lab VMs) with ping tests before hardware.</description>'
              '<keepDependencies>false</keepDependencies><properties/>'
              '<definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition" plugin="workflow-cps">'
              '<script>%s</script><sandbox>true</sandbox></definition><disabled>false</disabled></flow-definition>'
              % escape(script))
    job = '%s/job/%s' % (folder, JOB)
    if s.get(job + '/api/json', timeout=15).status_code == 200:
        r = s.post(job + '/config.xml', data=config.encode(), headers=xml, timeout=15)
    else:
        r = s.post(folder + '/createItem', params={'name': JOB}, data=config.encode(), headers=xml, timeout=15)
    print('job', JOB, r.status_code)
    r.raise_for_status()
    print('job url:', job.replace(base, '<jenkins>'))


if __name__ == '__main__':
    main()
