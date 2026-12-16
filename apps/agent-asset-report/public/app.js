const $ = (id) => document.getElementById(id);
const customId = '__custom_interface__';
const tokenKey = 'agent-asset-report-access';
const fragmentToken = new URLSearchParams(location.hash.slice(1)).get('access');
let accessToken = fragmentToken;
if (fragmentToken !== null) history.replaceState(null, '', location.pathname + location.search);
try {
	if (fragmentToken) sessionStorage.setItem(tokenKey, fragmentToken);
	else if (fragmentToken === null) accessToken = sessionStorage.getItem(tokenKey);
} catch {
	// The startup link still works when session storage is unavailable.
}

function element(tag, text, className) {
	const node = document.createElement(tag);
	if (text !== undefined) node.textContent = text;
	if (className) node.className = className;
	return node;
}

function status(id, text, error = false) {
	const node = $(id);
	node.textContent = text;
	node.classList.toggle('error', error);
}

async function request(path, options = {}) {
	if (!accessToken) throw new Error('缺少访问令牌，请使用服务器启动时给出的链接。');
	const headers = { Authorization: `Bearer ${accessToken}` };
	if (options.body !== undefined) headers['Content-Type'] = 'application/json';
	const response = await fetch(path, { ...options, headers, redirect: 'error', cache: 'no-store' });
	if (!response.ok) {
		const failure = await response.json().catch(() => null);
		const error = new Error(failure?.error || `请求失败（HTTP ${response.status}）。`);
		error.status = response.status;
		throw error;
	}
	return response;
}

async function api(path, method = 'GET', payload) {
	return (await request(path, { method, body: payload === undefined ? undefined : JSON.stringify(payload) })).json();
}

function externalLink(raw, text) {
	try {
		const url = new URL(raw);
		if (url.protocol !== 'https:' || url.username || url.password) return null;
		const link = element('a', text);
		link.href = url.href;
		link.target = '_blank';
		link.rel = 'noopener noreferrer';
		return link;
	} catch {
		return null;
	}
}

let jobBusy = false;
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const workbookName = 'ai-entry-report.xlsx';
const batchWorkbookName = 'ai-entry-batch-report.xlsx';
const batchesPath = '/api/batches';
const verdictLabels = { found: '发现入口', not_found: '未发现' };
const runPath = (id) => `/api/runs/${encodeURIComponent(id)}`;
const batchPath = (id) => `${batchesPath}/${encodeURIComponent(id)}`;
const downloadButton = $('download-report');
const authorizationButton = $('open-authorization');
const resultDialog = $('result-dialog');
const resultRows = $('result-rows');
const retryBatchButton = $('retry-batch');
let resultView;
let downloadingView;
let pendingBatchDetail;
let unauthorizedTarget;

function rememberBatch(id) {
	const url = new URL(location.href);
	if (id) url.searchParams.set('batch', id);
	else if (url.searchParams.has('batch')) url.searchParams.delete('batch');
	else return;
	history.replaceState(history.state, '', url);
}

function setJobBusy(busy) {
	jobBusy = busy;
	$('start-run').disabled = busy;
	$('target').readOnly = busy;
	syncDownloadButton();
	syncBatchControls();
}

function verdictBadge(verdict, mark) {
	const label = verdictLabels[verdict];
	const badge = element('span', undefined, `verdict verdict-${verdict}`);
	const glyph = element('span', mark);
	badge.append(glyph);
	if (label) {
		glyph.setAttribute('aria-hidden', 'true');
		badge.append(element('span', label));
	}
	return badge;
}

const evidenceKindLabels = { measured: '实测记录', reference: '参考资料' };

function attackFields(fields) {
	const list = element('dl', undefined, 'attack-fields');
	for (const [label, value] of fields) {
		if (value === undefined || value === '') continue;
		const field = element('dd', undefined, 'cell-text');
		if (value instanceof Node) field.append(value);
		else field.textContent = value;
		list.append(element('dt', label), field);
	}
	return list;
}

function attackEvidenceItem({ id, kind, label, source, recordedAt, operation, excerpt, request, response }) {
	const item = element('li');
	const disclosure = element('details');
	const summary = element('summary', `${id} · ${label}`);
	disclosure.append(summary, attackFields([
		['类型', evidenceKindLabels[kind]], ['来源', source], ['记录时间', recordedAt], ['操作', operation], ['摘录', excerpt],
	]));
	for (const [name, text] of [['请求摘要', request], ['响应摘要', response]]) {
		if (!text) continue;
		const snippet = element('details', undefined, 'attack-snippet');
		snippet.append(element('summary', `查看${name}`), element('pre', text));
		disclosure.append(snippet);
	}
	const back = element('button', '返回引用处', 'text-button attack-evidence-return');
	back.type = 'button';
	back.hidden = true;
	let citation;
	back.addEventListener('click', () => citation.focus());
	disclosure.append(back);
	item.append(disclosure);
	return {
		item,
		operation,
		request,
		response,
		reveal(from) {
			citation = from;
			back.hidden = false;
			disclosure.open = true;
			item.scrollIntoView({ block: 'nearest' });
			summary.focus();
		},
	};
}

function addAttackCitations(fields, ids, evidenceById) {
	if (!ids.length) return;
	const citations = element('div', undefined, 'attack-citations');
	for (const id of ids) {
		const evidence = evidenceById.get(id);
		if (!evidence) continue;
		const button = element('button', id, 'text-button');
		button.type = 'button';
		button.setAttribute('aria-label', `查看证据 ${id}`);
		button.addEventListener('click', () => evidence.reveal(button));
		citations.append(button);
	}
	if (citations.childElementCount) fields.push(['对应证据', citations]);
}

function attackRiskItem({ id, title, fact, limit, status, recommendation, acceptance, evidenceIds }, evidenceById) {
	const item = element('li');
	const heading = element('p');
	heading.append(element('strong', `${id} · ${title}`));
	const fields = [['判定状态', status]];
	const operations = new Set();
	const requests = [];
	const responses = [];
	for (const evidenceId of evidenceIds) {
		const evidence = evidenceById.get(evidenceId);
		if (evidence?.operation) operations.add(evidence.operation);
		if (evidence?.request) requests.push(`${evidenceIds.length > 1 ? `${evidenceId} · ` : ''}${evidence.request}`);
		if (evidence?.response) responses.push(`${evidenceIds.length > 1 ? `${evidenceId} · ` : ''}${evidence.response}`);
	}
	if (operations.size) fields.push(['操作及条件', [...operations].join('\n')]);
	addAttackCitations(fields, evidenceIds, evidenceById);
	fields.push(['判断事实', fact], ['限制与口径', limit], ['修复建议', recommendation], ['复核标准', acceptance]);
	item.append(heading, attackFields(fields));
	for (const [name, lines] of [['请求摘要', requests], ['响应摘要', responses]]) {
		if (!lines.length) continue;
		const snippet = element('details', undefined, 'attack-snippet');
		snippet.append(element('summary', `查看${name}`), element('pre', lines.join('\n\n')));
		item.append(snippet);
	}
	return item;
}

function attackSurfaceItem({ id, category, object, owner, summary, status, evidenceIds, details }, evidenceById) {
	const item = element('li');
	const fields = [['类别', category], ['归属', owner], ['攻击面状态', status], ['说明', summary]];
	addAttackCitations(fields, evidenceIds, evidenceById);
	item.append(element('h5', `${id} · ${object}`), attackFields(fields));
	if (details.length) {
		const risks = element('ul', undefined, 'attack-risk-list');
		risks.setAttribute('role', 'list');
		for (const risk of details) risks.append(attackRiskItem(risk, evidenceById));
		item.append(element('h6', '风险面详述'), risks);
	}
	return item;
}

function renderAttackSurface({ scope, unassessed, evidence, surfaces }) {
	$('attack-scope').textContent = scope;
	$('attack-unassessed-list').replaceChildren(...unassessed.map((note) => element('li', note)));
	$('attack-unassessed').hidden = !unassessed.length;

	const evidenceById = new Map();
	const evidenceList = $('attack-evidence-list');
	evidenceList.replaceChildren();
	for (const entry of evidence) {
		const rendered = attackEvidenceItem(entry);
		evidenceById.set(entry.id, rendered);
		evidenceList.append(rendered.item);
	}
	$('attack-evidence').hidden = !evidence.length;

	const inventory = $('attack-surfaces');
	inventory.replaceChildren(...surfaces.map((surface) => attackSurfaceItem(surface, evidenceById)));
	$('attack-empty').hidden = Boolean(surfaces.length);
}

function openResultDetails(result, summary, button) {
	const { row: [url, mark, evidence, detail], verdict, coverage, coverageNote, attackSurface, presentation } = result;
	const unobserved = coverage === 'no_evidence';
	const types = $('result-dialog-types');
	const refs = $('result-basis-refs');
	const notes = $('result-scope-notes');
	const original = $('result-original-detail');
	$('result-dialog-target').textContent = `目标：${url}`;
	$('result-dialog-verdict').replaceChildren(verdictBadge(verdict, mark));
	types.textContent = presentation?.types.join('、') ?? '';
	types.hidden = !types.textContent;
	$('result-basis').textContent = unobserved ? coverageNote : summary;
	refs.textContent = presentation?.evidenceIds.length ? `依据：${presentation.evidenceIds.join('、')}` : '';
	refs.hidden = !refs.textContent;
	$('result-scope').textContent = unobserved ? '本次未取得可用页面证据，无法核查防护。'
		: '仅观察页面，未提交输入，未验证入口可用性或防护是否有效。';
	notes.replaceChildren(...(presentation?.notes.map((note) => element('li', note)) ?? []));
	notes.hidden = !notes.childElementCount;
	renderAttackSurface(attackSurface);
	$('result-original-evidence').textContent = evidence;
	original.textContent = presentation ? '' : detail;
	original.hidden = !!presentation;
	$('result-original').open = false;

	// Native dialog restoration returns focus to the element active at showModal().
	button.focus({ preventScroll: true });
	resultDialog.showModal();
	$('result-dialog-body').scrollTop = 0;
}

function cancelPendingBatchDetail() {
	if (!pendingBatchDetail) return;
	pendingBatchDetail = undefined;
	status('result-detail-status', '');
}

function setResultView(view) {
	resultView = view;
	pendingBatchDetail = undefined;
	if (resultDialog.open) resultDialog.close();
	resultRows.replaceChildren();
	$('results').hidden = !view;
	retryBatchButton.hidden = true;
	status('batch-progress', '');
	status('result-detail-status', '');
	status('download-status', '');
	syncDownloadButton();
}

function resultSummary(coverage, summary) {
	return summary ?? (coverage === 'no_evidence' ? '未取得页面证据。' : '原始证据见详情。');
}

function renderVerdict(cell, verdict, mark, coverage) {
	cell.replaceChildren(verdictBadge(verdict, mark));
	if (coverage === 'partial') cell.append(element('p', '仅取得部分页面证据', 'verdict-note hint'));
}

function detailButton(open, line) {
	const button = element('button', '查看详情', 'secondary result-detail-button');
	button.type = 'button';
	button.setAttribute('aria-haspopup', 'dialog');
	if (line !== undefined) button.setAttribute('aria-label', `查看详情（第 ${line} 行）`);
	button.addEventListener('click', () => open(button));
	return button;
}

function renderResult({ id, result }) {
	const { row: [url, mark], verdict, coverage, presentation } = result;
	const summary = resultSummary(coverage, presentation?.summary);
	const verdictCell = element('td');
	renderVerdict(verdictCell, verdict, mark, coverage);
	const detailCell = element('td');
	detailCell.append(detailButton((button) => openResultDetails(result, summary, button)));
	const row = element('tr');
	row.append(element('td', url), verdictCell, element('td', summary), detailCell);
	resultRows.append(row);

	resultView = { workbook: { path: `${runPath(id)}/${workbookName}`, name: workbookName } };
	downloadButton.textContent = '下载 Excel';
	$('results').hidden = false;
	status('run-status', `识别完成：${verdictLabels[verdict] ?? mark}。`);
}

function syncDownloadButton() {
	downloadButton.disabled = jobBusy || !resultView?.workbook || downloadingView === resultView;
}

downloadButton.addEventListener('click', async () => {
	if (downloadButton.disabled) return;
	const view = resultView;
	const { path, name } = view.workbook;
	downloadingView = view;
	syncDownloadButton();
	status('download-status', '正在准备下载…');
	try {
		const blob = await (await request(path)).blob();
		if (resultView !== view) return;
		const blobUrl = URL.createObjectURL(blob);
		const link = element('a');
		link.href = blobUrl;
		link.download = name;
		document.body.append(link);
		link.click();
		link.remove();
		setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
		status('download-status', '已开始下载 Excel。');
	} catch (error) {
		if (resultView === view) status('download-status', error.message, true);
	} finally {
		if (downloadingView === view) downloadingView = undefined;
		syncDownloadButton();
	}
});

$('run-form').addEventListener('submit', async (event) => {
	event.preventDefault();
	if (jobBusy) return;
	const url = $('target').value;
	setJobBusy(true);
	cancelPendingBatchDetail();
	authorizationButton.hidden = true;
	unauthorizedTarget = undefined;
	status('run-status', '正在提交…');
	let accepted = false;
	try {
		const response = await request('/api/runs', { method: 'POST', body: JSON.stringify({ url }) });
		accepted = true;
		setResultView();
		rememberBatch();
		status('run-status', '正在识别…');
		let run = await response.json();
		const path = runPath(run.id);
		while (run.status === 'running') {
			await delay(1200);
			run = await api(path);
		}
		if (run.status === 'failed') status('run-status', run.error || '识别失败，请重试。', true);
		else renderResult(run);
	} catch (error) {
		if (!accepted && error.status === 403) {
			unauthorizedTarget = url;
			authorizationButton.hidden = false;
		}
		status('run-status', accepted ? `无法读取任务结果：${error.message}` : error.message, true);
	} finally {
		setJobBusy(false);
	}
});

const batchRowLabels = { skipped: '跳过', queued: '排队中', running: '识别中', failed: '失败' };

async function loadBatchDetails(view, runId, button) {
	if (pendingBatchDetail?.button === button) return;
	const pending = { button };
	pendingBatchDetail = pending;
	status('result-detail-status', '正在读取详情…');
	try {
		const run = await api(runPath(runId));
		if (pendingBatchDetail !== pending || resultView !== view) return;
		if (run.status !== 'completed') {
			status('result-detail-status', run.error ?? '无法读取识别详情。', true);
			return;
		}
		const { result } = run;
		status('result-detail-status', '');
		openResultDetails(result, resultSummary(result.coverage, result.presentation?.summary), button);
	} catch (error) {
		if (pendingBatchDetail === pending && resultView === view) status('result-detail-status', error.message, true);
	} finally {
		if (pendingBatchDetail === pending) pendingBatchDetail = undefined;
	}
}

function renderBatchRow(view, row) {
	let entry = view.rows.get(row.line);
	if (entry?.status === row.status) return;
	if (!entry) {
		const site = element('td');
		site.append(element('p', `第 ${row.line} 行`, 'batch-result-line hint'), row.url ?? row.input);
		if (row.url && row.url !== row.input) site.append(element('p', `输入：${row.input}`, 'batch-result-input hint'));
		const node = element('tr');
		node.append(site, element('td'), element('td'), element('td'));
		entry = { node };
		view.rows.set(row.line, entry);
		resultRows.append(node);
	}
	entry.status = row.status;
	const [, verdict, evidence, details] = entry.node.cells;
	if (row.status === 'completed') {
		const result = row.result;
		renderVerdict(verdict, result.verdict, result.mark, result.coverage);
		evidence.textContent = resultSummary(result.coverage, result.summary);
		details.append(detailButton((button) => { void loadBatchDetails(view, row.runId, button); }, row.line));
	} else {
		verdict.replaceChildren(element('span', batchRowLabels[row.status], `verdict verdict-${row.status}`));
		evidence.textContent = row.error ?? '';
	}
}

function renderBatch(view, batch) {
	let completed = 0;
	let failed = 0;
	let skipped = 0;
	for (const row of batch.rows) {
		if (row.status === 'completed') completed++;
		else if (row.status === 'failed') failed++;
		else if (row.status === 'skipped') skipped++;
		renderBatchRow(view, row);
	}
	const title = batch.status === 'completed' ? '批量识别结束' : '正在批量识别';
	view.progress = `${title}：已处理 ${completed + failed} / ${batch.rows.length - skipped} 行（完成 ${completed} 行，失败 ${failed} 行，跳过 ${skipped} 行）。`;
	if ($('batch-progress').textContent !== view.progress) status('batch-progress', view.progress);
}

function beginBatchView(id) {
	const view = { id, rows: new Map() };
	setResultView(view);
	downloadButton.textContent = '下载汇总 Excel';
	authorizationButton.hidden = true;
	unauthorizedTarget = undefined;
	status('run-status', '批量识别进度与结果见下方。');
	return view;
}

async function followBatch(view, batch) {
	retryBatchButton.hidden = true;
	const path = batchPath(view.id);
	try {
		if (!batch) {
			status('batch-progress', `正在读取批量进度…${view.progress ? ` ${view.progress}` : ''}`);
			batch = await api(path);
		}
		while (resultView === view) {
			renderBatch(view, batch);
			if (batch.status === 'completed') {
				view.workbook = { path: `${path}/${batchWorkbookName}`, name: batchWorkbookName };
				setJobBusy(false);
				return;
			}
			await delay(1200);
			if (resultView !== view) return;
			batch = await api(path);
		}
	} catch (error) {
		if (resultView !== view) return;
		status('batch-progress', `无法读取批量进度：${error.message}${view.progress ? ` 上次进度：${view.progress}` : ''}`, true);
		if (error.status === 404) {
			rememberBatch();
			setJobBusy(false);
		} else {
			// The task may still be running. Re-read its status before taking another submission.
			retryBatchButton.hidden = false;
		}
	}
}

retryBatchButton.addEventListener('click', () => {
	if (!retryBatchButton.hidden) void followBatch(resultView);
});

const maxBatchRows = 100;
const maxBatchFileBytes = 256 * 1024;
const batchDialog = $('batch-dialog');
const batchRows = $('batch-rows');
const batchFile = $('batch-file');
const addBatchButton = $('add-batch-row');
const startBatchButton = $('start-batch');
const retryBatchPreview = $('retry-batch-preview');
const batchDraft = [];
let batchRowId = 0;
let batchSubmitting = false;
let batchFileLoad;
let batchPreviewTimer;
let batchPreviewVersion = 0;
let readyBatchCount = 0;

function syncBatchControls() {
	batchRows.inert = batchSubmitting;
	$('close-batch').disabled = batchSubmitting;
	$('batch-job-busy').hidden = !jobBusy || batchSubmitting;
	batchFile.disabled = batchSubmitting || Boolean(batchFileLoad);
	addBatchButton.disabled = batchSubmitting || batchDraft.length >= maxBatchRows;
	startBatchButton.disabled = jobBusy || Boolean(batchFileLoad) || !readyBatchCount;
	const label = readyBatchCount ? `开始识别 ${readyBatchCount} 条` : '开始批量识别';
	if (startBatchButton.textContent !== label) startBatchButton.textContent = label;
}

function batchAddresses() {
	return batchDraft.map(({ input }) => input.value);
}

function setDraftPosition(row, index) {
	row.label.textContent = `第 ${index + 1} 行地址`;
	row.remove.setAttribute('aria-label', `移除第 ${index + 1} 行地址`);
}

function appendDraftRow(address = '') {
	const item = element('li');
	const input = element('input');
	input.id = `batch-address-${++batchRowId}`;
	input.type = 'text';
	input.inputMode = 'url';
	input.autocomplete = 'off';
	input.autocapitalize = 'off';
	input.spellcheck = false;
	input.value = address;
	const label = element('label');
	label.htmlFor = input.id;
	const indicator = element('p', undefined, 'batch-row-status');
	indicator.id = `${input.id}-status`;
	input.setAttribute('aria-describedby', indicator.id);
	const remove = element('button', '移除', 'secondary');
	remove.type = 'button';
	const row = { item, input, label, indicator, remove };
	setDraftPosition(row, batchDraft.length);
	batchDraft.push(row);
	item.append(label, input, remove, indicator);
	batchRows.append(item);
	$('batch-empty').hidden = true;

	input.addEventListener('input', () => queueBatchPreview());
	remove.addEventListener('click', () => {
		const index = batchDraft.indexOf(row);
		batchDraft.splice(index, 1);
		row.item.remove();
		for (let i = index; i < batchDraft.length; i++) setDraftPosition(batchDraft[i], i);
		$('batch-empty').hidden = batchDraft.length > 0;
		queueBatchPreview();
		(batchDraft[index]?.input ?? batchDraft.at(-1)?.input ?? addBatchButton).focus();
	});
	return input;
}

function setDraftStatus(row, state, text) {
	if (row.indicator.dataset.state === state && row.indicator.textContent === text) return;
	row.indicator.dataset.state = state;
	row.indicator.textContent = text;
	if (state === 'invalid' || state === 'duplicate') row.input.setAttribute('aria-invalid', 'true');
	else row.input.removeAttribute('aria-invalid');
}

function showBatchCount(ready) {
	readyBatchCount = ready;
	status('batch-preview-status', `可提交 ${ready} 行，共 ${batchDraft.length} 行。`);
	syncBatchControls();
}

function invalidateBatchPreview() {
	clearTimeout(batchPreviewTimer);
	return ++batchPreviewVersion;
}

function queueBatchPreview(ms = 250) {
	const version = invalidateBatchPreview();
	readyBatchCount = undefined;
	retryBatchPreview.hidden = true;
	status('batch-submit-status', '');
	let hasAddress = false;
	for (const row of batchDraft) {
		if (row.input.value.trim()) {
			hasAddress = true;
			setDraftStatus(row, 'pending', '待检查');
		} else setDraftStatus(row, 'empty', '待填写');
	}
	if (!hasAddress) {
		showBatchCount(0);
		return;
	}
	syncBatchControls();
	status('batch-preview-status', `正在检查 ${batchDraft.length} 行地址…`);
	batchPreviewTimer = setTimeout(() => { void previewBatch(version); }, ms);
}

async function previewBatch(version) {
	try {
		const { rows } = await api(`${batchesPath}/preview`, 'POST', { addresses: batchAddresses() });
		if (version !== batchPreviewVersion) return;
		let ready = 0;
		rows.forEach((row, index) => {
			const text = row.status === 'invalid' ? `地址无效：${row.error}`
				: row.status === 'duplicate' ? `与第 ${row.firstLine} 行重复`
				: row.status === 'ready' ? '可提交' : '待填写';
			if (row.status === 'ready') ready++;
			setDraftStatus(batchDraft[index], row.status, text);
		});
		showBatchCount(ready);
	} catch (error) {
		if (version !== batchPreviewVersion) return;
		status('batch-preview-status', `无法检查地址：${error.message}`, true);
		retryBatchPreview.hidden = false;
	}
}

async function importBatchFile() {
	const file = batchFile.files[0];
	batchFile.value = '';
	if (!file) return;
	if (!/\.txt$/i.test(file.name) && file.type !== 'text/plain') {
		status('batch-file-status', '请选择 TXT 文件。', true);
		return;
	}
	if (file.size > maxBatchFileBytes) {
		status('batch-file-status', 'TXT 文件超过 256 KiB，未添加任何地址。', true);
		return;
	}

	const load = {};
	batchFileLoad = load;
	syncBatchControls();
	status('batch-file-status', '正在读取 TXT 文件…');
	const bytes = await file.arrayBuffer().catch(() => null);
	if (batchFileLoad !== load) return;
	batchFileLoad = undefined;
	syncBatchControls();
	if (!bytes) {
		status('batch-file-status', '无法读取 TXT 文件，请重新选择。', true);
		return;
	}

	let text;
	try {
		text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
	} catch {
		status('batch-file-status', 'TXT 文件不是有效的 UTF-8，未添加任何地址。', true);
		return;
	}
	const addresses = [];
	for (const [address] of text.matchAll(/[^\r\n]+/g)) {
		if (!address.trim()) continue;
		if (batchDraft.length + addresses.length >= maxBatchRows) {
			status('batch-file-status', `导入后会超过 ${maxBatchRows} 行上限，未添加任何地址。`, true);
			return;
		}
		addresses.push(address);
	}
	if (!addresses.length) {
		status('batch-file-status', 'TXT 文件没有非空地址。', true);
		return;
	}

	for (const address of addresses) appendDraftRow(address);
	status('batch-file-status', `已从 TXT 文件添加 ${addresses.length} 行。`);
	queueBatchPreview();
}

function closeBatchDialog() {
	if (batchSubmitting) return;
	invalidateBatchPreview();
	if (batchFileLoad) {
		batchFileLoad = undefined;
		status('batch-file-status', '');
		syncBatchControls();
	}
	batchDialog.close();
}

$('open-batch').addEventListener('click', () => {
	cancelPendingBatchDetail();
	batchDialog.showModal();
	if (readyBatchCount === undefined) queueBatchPreview(0);
});
$('close-batch').addEventListener('click', closeBatchDialog);
batchDialog.addEventListener('cancel', (event) => {
	event.preventDefault();
	closeBatchDialog();
});
batchFile.addEventListener('change', importBatchFile);
addBatchButton.addEventListener('click', () => {
	const input = appendDraftRow();
	queueBatchPreview();
	input.focus();
});
retryBatchPreview.addEventListener('click', () => queueBatchPreview(0));

startBatchButton.addEventListener('click', async () => {
	if (startBatchButton.disabled) return;
	const addresses = batchAddresses();
	batchSubmitting = true;
	setJobBusy(true);
	status('batch-submit-status', '正在提交批量识别…');

	let batch;
	try {
		batch = await api(batchesPath, 'POST', { addresses });
	} catch (error) {
		status('batch-submit-status', error.message, true);
		batchSubmitting = false;
		setJobBusy(false);
		startBatchButton.focus();
		return;
	}

	batchSubmitting = false;
	batchDraft.length = 0;
	batchRows.replaceChildren();
	$('batch-empty').hidden = false;
	status('batch-file-status', '');
	queueBatchPreview();
	batchDialog.close();
	rememberBatch(batch.id);
	void followBatch(beginBatchView(batch.id), batch);
});

const savedBatchId = new URLSearchParams(location.search).get('batch');
if (savedBatchId) {
	setJobBusy(true);
	void followBatch(beginBatchView(savedBatchId));
}

const authorizedUrlsPath = '/api/config/authorized-urls';
let authorizedUrlsBusy = false;

function renderAuthorizedUrls(entries) {
	const count = $('authorized-urls-count');
	count.textContent = `${entries.length} 个`;
	count.hidden = false;
	const list = $('authorized-urls-list');
	list.replaceChildren();
	if (!entries.length) list.append(element('li', '暂无授权网址。', 'hint'));
	for (const { url, source } of entries) {
		const row = element('li');
		row.append(element('span', url));
		if (source === 'startup') {
			row.append(element('span', '启动配置', 'hint'));
		} else {
			const remove = element('button', '移除', 'secondary');
			remove.type = 'button';
			remove.setAttribute('aria-label', `移除 ${url}`);
			remove.addEventListener('click', () => { void updateAuthorizedUrls('DELETE', url); });
			row.append(remove);
		}
		list.append(row);
	}
}

async function updateAuthorizedUrls(method = 'GET', url) {
	if (authorizedUrlsBusy) return;
	authorizedUrlsBusy = true;
	const form = $('authorized-urls-form');
	const list = $('authorized-urls-list');
	const retry = $('retry-authorized-urls');
	form.inert = true;
	list.inert = true;
	retry.disabled = true;
	status('authorized-urls-status', method === 'GET' ? '正在读取授权网址…' : '正在保存授权网址…');
	try {
		renderAuthorizedUrls(await api(authorizedUrlsPath, method, url === undefined ? undefined : { url }));
		if (method === 'POST') $('authorized-url').value = '';
		retry.hidden = true;
		status('authorized-urls-status', method === 'POST' ? '已添加，可返回首页开始识别。' :
			method === 'DELETE' ? '已移除，不影响正在运行的任务。' : '');
	} catch (error) {
		status('authorized-urls-status', error.message, true);
		retry.hidden = false;
	} finally {
		retry.disabled = false;
		list.inert = false;
		form.inert = false;
		authorizedUrlsBusy = false;
	}
}

$('authorized-urls-form').addEventListener('submit', (event) => {
	event.preventDefault();
	void updateAuthorizedUrls('POST', $('authorized-url').value);
});
$('retry-authorized-urls').addEventListener('click', () => { void updateAuthorizedUrls(); });

let config;
let configBusy = false;
let login = null;

function setOptions(select, values, selected) {
	select.replaceChildren();
	for (const [value, text] of values) {
		const option = element('option', text);
		option.value = value;
		select.append(option);
	}
	if (values.some(([value]) => value === selected)) select.value = selected;
}

function renderThinking() {
	const model = config.models.find((item) => item.provider === $('provider').value && item.id === $('model').value);
	const levels = model?.levels ?? [];
	const selection = config.selection;
	setOptions($('thinking'), levels.length ? levels.map((level) => [level, level]) : [['off', '无可选级别']],
		selection && model && selection.provider === model.provider && selection.modelId === model.id ? selection.thinking : undefined);
	$('thinking').disabled = !levels.length;
	$('save-model').disabled = !model;
}

function updateKeyRequirement() {
	const reuse = Boolean(config.custom && $('base-url').value.trim() === config.custom.baseUrl);
	$('api-key').required = !reuse;
	$('key-hint').textContent = reuse ? '留空将继续使用已保存的密钥。' : '首次配置或更换 Base URL 时必须输入新密钥。';
}

function renderProvider() {
	const id = $('provider').value;
	const custom = id === customId;
	$('native-fields').hidden = custom;
	$('custom-fields').hidden = !custom;
	$('api-key').value = '';
	if (custom) {
		$('base-url').value = config.custom?.baseUrl ?? '';
		$('model-id').value = config.custom?.modelId ?? '';
		updateKeyRequirement();
		return;
	}
	const provider = config.providers.find((item) => item.id === id);
	$('provider-auth-status').textContent = provider.configured ? '已有可用认证。' :
		provider.methods.length ? '尚未配置认证。' : '此服务商没有可选的交互认证方式。';
	$('auth-controls').hidden = !provider.methods.length;
	setOptions($('auth-method'), provider.methods.map((method) => [method, method === 'oauth' ? 'OAuth 登录' : 'API Key']));
	const models = config.models.filter((item) => item.provider === id);
	setOptions($('model'), models.length ? models.map((item) => [item.id, item.name || item.id]) : [['', '无可用模型']],
		config.selection?.provider === id ? config.selection.modelId : undefined);
	$('model').disabled = !models.length;
	renderThinking();
}

function renderConfig(view, keepProvider) {
	config = view;
	const selected = view.selection?.provider === view.custom?.provider && view.custom ? customId : view.selection?.provider;
	setOptions($('provider'), [...view.providers.filter((item) => item.id !== view.custom?.provider)
		.map((item) => [item.id, item.name]), [customId, '自定义接口']], keepProvider ?? selected);
	$('retry-config').hidden = true;
	$('config-fields').hidden = false;
	renderProvider();
}

function lockConfig(busy) {
	configBusy = busy;
	$('config-fields').inert = busy;
	$('retry-config').disabled = busy;
}

async function loadConfig() {
	lockConfig(true);
	$('config-fields').hidden = true;
	status('config-notice', '正在加载配置…');
	try {
		renderConfig(await api('/api/config'));
		status('config-notice', '');
	} catch (error) {
		status('config-notice', error.message, true);
		$('retry-config').hidden = false;
	} finally {
		lockConfig(false);
	}
}

async function saveConfig(path, payload, provider, button) {
	lockConfig(true);
	button.disabled = true;
	status('config-notice', '正在保存配置…');
	try {
		renderConfig(await api(path, 'POST', payload), provider);
		status('config-notice', '模型配置已保存。');
	} catch (error) {
		status('config-notice', error.message, true);
	} finally {
		button.disabled = false;
		lockConfig(false);
	}
}

function openConfig(prefill) {
	cancelPendingBatchDetail();
	const authorization = $('authorized-urls');
	if (prefill !== undefined) {
		authorization.open = true;
		$('authorized-url').value = prefill;
	}
	$('config-dialog').showModal();
	if (prefill !== undefined) authorization.querySelector('summary').focus();
	void updateAuthorizedUrls();
	if (!configBusy && !login) void loadConfig();
}

$('open-config').addEventListener('click', () => openConfig());
authorizationButton.addEventListener('click', () => openConfig(unauthorizedTarget));
$('retry-config').addEventListener('click', loadConfig);
$('provider').addEventListener('change', () => {
	status('config-notice', '');
	renderProvider();
});
$('model').addEventListener('change', renderThinking);
$('base-url').addEventListener('input', updateKeyRequirement);
$('select-model').addEventListener('submit', (event) => {
	event.preventDefault();
	if (configBusy || login) return;
	const provider = $('provider').value;
	void saveConfig('/api/config/select', { provider, modelId: $('model').value, thinking: $('thinking').value },
		provider, $('save-model'));
});
$('custom-fields').addEventListener('submit', (event) => {
	event.preventDefault();
	if (configBusy || login) return;
	const input = $('api-key');
	const payload = { baseUrl: $('base-url').value.trim(), modelId: $('model-id').value.trim(), apiKey: input.value };
	input.value = '';
	void saveConfig('/api/config/custom', payload, customId, event.submitter ?? $('custom-fields').querySelector('button'));
});

function loginPath(flow) {
	return `/api/login/${encodeURIComponent(flow.id)}`;
}

function resetLogin(flow) {
	if (login !== flow) return;
	clearTimeout(flow.timer);
	login = null;
	$('login-flow').hidden = true;
	$('login-link').replaceChildren();
	$('login-answer').replaceChildren();
	$('provider').disabled = false;
	$('auth-controls').inert = false;
	$('select-model').inert = false;
}

function renderPrompt(flow, prompt) {
	if (flow.promptId === prompt?.id) return;
	flow.promptId = prompt?.id;
	const form = $('login-answer');
	form.replaceChildren();
	form.hidden = !prompt;
	if (!prompt) return;
	const label = element('label', prompt.message);
	label.htmlFor = 'prompt-answer';
	const input = element(prompt.type === 'select' ? 'select' : 'input');
	input.id = 'prompt-answer';
	input.required = true;
	if (prompt.type === 'select') {
		setOptions(input, (prompt.options ?? []).map((option) => [option.id,
			option.description ? `${option.label} — ${option.description}` : option.label]));
	} else {
		input.type = prompt.type === 'secret' ? 'password' : 'text';
		input.autocomplete = prompt.type === 'secret' ? 'new-password' : 'off';
		input.spellcheck = false;
	}
	const submit = element('button', '提交认证信息');
	form.append(label, input, submit);
}

function renderLoginLink(flow, value) {
	if (flow.link?.url === value?.url && flow.link?.code === value?.code &&
		flow.link?.instructions === value?.instructions) return;
	flow.link = value;
	const box = $('login-link');
	box.replaceChildren();
	if (!value) return;
	box.append(externalLink(value.url, '打开授权页面（新窗口）') ?? element('p', '授权链接不可安全打开。'));
	if (value.code) box.append(element('p', `设备代码：${value.code}`, 'device-code'));
	if (value.instructions) box.append(element('p', value.instructions));
}

function schedulePoll(flow) {
	clearTimeout(flow.timer);
	flow.timer = setTimeout(async () => {
		if (login !== flow || flow.busy) return;
		const version = flow.version;
		try {
			const result = await api(loginPath(flow));
			if (login === flow && flow.version === version) await acceptLogin(flow, result);
		} catch (error) {
			if (login !== flow || flow.version !== version) return;
			status('login-status', `${error.message} 正在重试状态查询…`, true);
			schedulePoll(flow);
		}
	}, 1200);
}

async function acceptLogin(flow, result) {
	flow.id = result.id;
	if (result.state === 'pending') {
		status('login-status', result.notice || '等待完成认证…');
		renderLoginLink(flow, result.link);
		renderPrompt(flow, result.prompt);
		schedulePoll(flow);
		return;
	}
	if (result.state === 'failed') {
		resetLogin(flow);
		status('config-notice', result.error || '认证失败，请重新开始。', true);
		return;
	}
	lockConfig(true);
	resetLogin(flow);
	status('config-notice', '认证完成，正在读取可用模型…');
	try {
		renderConfig(await api('/api/config'), flow.provider);
		status('config-notice', '认证完成。请选择并保存模型。');
	} catch (error) {
		status('config-notice', error.message, true);
		$('retry-config').hidden = false;
	} finally {
		lockConfig(false);
	}
}

$('start-login').addEventListener('click', async () => {
	if (login || configBusy) return;
	const flow = { provider: $('provider').value, version: 0, busy: true };
	login = flow;
	$('provider').disabled = true;
	$('auth-controls').inert = true;
	$('select-model').inert = true;
	$('login-flow').hidden = false;
	$('cancel-login').disabled = true;
	status('config-notice', '');
	status('login-status', '正在启动认证…');
	try {
		const result = await api('/api/login', 'POST', { provider: flow.provider, method: $('auth-method').value });
		flow.busy = false;
		await acceptLogin(flow, result);
	} catch (error) {
		resetLogin(flow);
		status('config-notice', error.message, true);
	} finally {
		$('cancel-login').disabled = false;
	}
});

$('login-answer').addEventListener('submit', async (event) => {
	event.preventDefault();
	const flow = login;
	if (!flow || flow.busy) return;
	const input = $('prompt-answer');
	const form = $('login-answer');
	const answer = input.value;
	if (input.type === 'password') input.value = '';
	flow.busy = true;
	flow.version++;
	clearTimeout(flow.timer);
	form.inert = true;
	$('cancel-login').disabled = true;
	try {
		await acceptLogin(flow, await api(`${loginPath(flow)}/answer`, 'POST', { promptId: flow.promptId, answer }));
	} catch (error) {
		status('login-status', error.message, true);
		schedulePoll(flow);
	} finally {
		flow.busy = false;
		form.inert = false;
		$('cancel-login').disabled = false;
	}
});

$('cancel-login').addEventListener('click', async () => {
	const flow = login;
	if (!flow || flow.busy) return;
	flow.busy = true;
	flow.version++;
	clearTimeout(flow.timer);
	$('login-answer').inert = true;
	$('cancel-login').disabled = true;
	try {
		await api(loginPath(flow), 'DELETE');
		resetLogin(flow);
		status('config-notice', '认证已取消，可以重新开始。');
	} catch (error) {
		status('login-status', error.message, true);
		schedulePoll(flow);
	} finally {
		flow.busy = false;
		$('login-answer').inert = false;
		$('cancel-login').disabled = false;
	}
});

$('config-dialog').addEventListener('close', () => {
	$('api-key').value = '';
	const input = $('prompt-answer');
	if (input?.type === 'password') input.value = '';
});
