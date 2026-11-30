(() => {
  const element = id => document.getElementById(id);
  const run = element('runDiagnostics');
  const copy = element('copyDiagnostics');
  const result = element('diagnosticResults');
  const copyStatus = element('diagnosticCopyStatus');
  const components = {python:'基础 Python', venv:'插件虚拟环境', curl_cffi:'curl_cffi', vault:'本地账号库', gui:'GUI 服务', network:'上游网络'};
  const statuses = {ok:'正常', warning:'需要检查', info:'提示'};
  let report;
  run.onclick = async () => {
    run.disabled = copy.disabled = true;
    result.textContent = '正在检查…';
    copyStatus.textContent = '';
    try {
      const response = await fetch('api/diagnostics', {
        method:'POST', credentials:'omit',
        headers:{'Content-Type':'application/json', 'X-GPTFree-Session':document.querySelector('meta[name="gptfree-session"]').content},
        body:JSON.stringify({network:element('diagnosticNetwork').checked === true}),
      });
      if (!response.ok) throw Error();
      const {version, checks} = await response.json();
      report = {version, checks:checks.map(({component, status, elapsedMs, reasonCode, nextStep}) =>
        ({component, status, elapsedMs, reasonCode, nextStep}))};
      const rows = report.checks.map(row => `${components[row.component]}（${statuses[row.status]}，${row.elapsedMs} 毫秒）\n${row.nextStep}`);
      result.textContent = [`GPT号池 ${version}`, ...rows].join('\n\n');
      copy.disabled = false;
    } catch { result.textContent = '无法获取诊断结果，请重新打开插件页面后再试。'; }
    finally { run.disabled = false; }
  };
  copy.onclick = async () => {
    const text = JSON.stringify(report, null, 2);
    try {
      await navigator.clipboard.writeText(text);
      copyStatus.textContent = '诊断结果已复制。';
    } catch {
      result.textContent = text;
      copyStatus.textContent = '请手动选择并复制诊断结果。';
    }
  };
})();
