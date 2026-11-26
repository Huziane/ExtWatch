"""Minimal local dashboard for ExtWatch with interactive upload and AI analysis.

FastAPI application serving:
- REST API for extensions, version history, risk scores, evidence, and package upload.
- A self-contained, responsive HTML/CSS/JS dashboard (zero external CDN dependencies).
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse

from .advanced_analysis import analyze_advanced
from .diff import diff_manifests
from .explainer import HybridExplainer, LocalOllamaClient, build_structured_assessment
from .manifest import load_manifest
from .risk import RiskDictionary
from .scoring import calculate_risk_score
from .static_analysis import analyze_package, diff_code_analysis
from .storage import HistoryStore
from .unpack import unpack

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ExtWatch Security Dashboard &amp; Analyzer</title>
  <style>
    :root {
      --bg: #0b1120;
      --card-bg: #1e293b;
      --card-border: #334155;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --accent: #38bdf8;
      --accent-glow: rgba(56, 189, 248, 0.25);
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #22c55e;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 2rem;
      line-height: 1.5;
    }
    header {
      margin-bottom: 2rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--card-border);
      padding-bottom: 1.5rem;
    }
    h1 { font-size: 1.75rem; font-weight: 700; color: var(--accent); }
    .subtitle { color: var(--text-muted); font-size: 0.9rem; }
    
    /* Stats */
    .stats-bar { display: flex; gap: 1.5rem; margin-bottom: 2rem; flex-wrap: wrap; }
    .stat-card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 8px;
      padding: 1rem 1.5rem;
      flex: 1;
      min-width: 180px;
    }
    .stat-val { font-size: 1.8rem; font-weight: 700; }
    .stat-lbl { color: var(--text-muted); font-size: 0.85rem; }

    /* Upload Card */
    .upload-card {
      background: linear-gradient(145deg, #1e293b 0%, #0f172a 100%);
      border: 1px solid var(--card-border);
      border-radius: 12px;
      padding: 1.5rem;
      margin-bottom: 2rem;
      box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
    }
    .upload-title {
      font-size: 1.2rem;
      font-weight: 600;
      color: var(--accent);
      margin-bottom: 0.5rem;
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }
    .dropzone {
      border: 2px dashed #475569;
      border-radius: 8px;
      padding: 2rem 1.5rem;
      text-align: center;
      cursor: pointer;
      background: rgba(15, 23, 42, 0.6);
      transition: all 0.2s;
      margin: 1rem 0;
    }
    .dropzone:hover, .dropzone.dragover {
      border-color: var(--accent);
      background: rgba(56, 189, 248, 0.05);
    }
    .dropzone-icon { font-size: 2rem; margin-bottom: 0.5rem; }
    .dropzone-text { color: var(--text-muted); font-size: 0.9rem; }
    .upload-controls {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
    }
    .ai-toggle {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      font-size: 0.9rem;
      cursor: pointer;
      user-select: none;
    }
    .ai-toggle input { cursor: pointer; width: 18px; height: 18px; }
    .ai-pill {
      font-size: 0.75rem;
      padding: 0.2rem 0.5rem;
      border-radius: 9999px;
      background: rgba(56, 189, 248, 0.15);
      color: var(--accent);
      border: 1px solid var(--accent);
    }
    .btn {
      background: var(--accent);
      color: #0b1120;
      font-weight: 600;
      padding: 0.6rem 1.25rem;
      border-radius: 6px;
      border: none;
      cursor: pointer;
      font-size: 0.9rem;
      transition: opacity 0.2s;
    }
    .btn:hover { opacity: 0.9; }
    .btn:disabled { opacity: 0.4; cursor: not-allowed; }

    /* Progress & Notification */
    .progress-box {
      display: none;
      background: rgba(56, 189, 248, 0.1);
      border: 1px solid var(--accent);
      border-radius: 6px;
      padding: 1rem;
      margin-top: 1rem;
      font-size: 0.9rem;
    }

    /* Modal / Report Container */
    #report-modal {
      display: none;
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 12px;
      padding: 2rem;
      margin-bottom: 2rem;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.5);
    }
    .report-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--card-border);
      padding-bottom: 1rem;
      margin-bottom: 1.5rem;
    }
    .report-title { font-size: 1.4rem; font-weight: 700; }
    .report-section { margin-bottom: 1.5rem; }
    .report-section-title {
      font-size: 1rem;
      font-weight: 600;
      color: var(--accent);
      margin-bottom: 0.6rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }
    .alert-narrative {
      background: #0f172a;
      border-left: 4px solid var(--accent);
      padding: 1.2rem;
      border-radius: 6px;
      font-family: inherit;
      white-space: pre-wrap;
      line-height: 1.6;
      font-size: 0.9rem;
    }

    /* Extension Grid */
    .ext-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(360px, 1fr));
      gap: 1.5rem;
    }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--card-border);
      border-radius: 8px;
      padding: 1.25rem;
      transition: transform 0.15s, border-color 0.15s;
      cursor: pointer;
    }
    .card:hover {
      transform: translateY(-2px);
      border-color: var(--accent);
    }
    .card-header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      margin-bottom: 0.75rem;
    }
    .ext-name { font-size: 1.15rem; font-weight: 600; word-break: break-all; }
    .badge {
      display: inline-block;
      padding: 0.25rem 0.6rem;
      border-radius: 9999px;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }
    .badge-CRITICAL { background: rgba(239, 68, 68, 0.2); color: var(--critical); border: 1px solid var(--critical); }
    .badge-HIGH { background: rgba(249, 115, 22, 0.2); color: var(--high); border: 1px solid var(--high); }
    .badge-MEDIUM { background: rgba(234, 179, 8, 0.2); color: var(--medium); border: 1px solid var(--medium); }
    .badge-LOW { background: rgba(34, 197, 94, 0.2); color: var(--low); border: 1px solid var(--low); }
    .ext-meta { color: var(--text-muted); font-size: 0.85rem; margin-bottom: 0.5rem; }
    .score-meter {
      background: #0f172a;
      border-radius: 4px;
      height: 8px;
      width: 100%;
      overflow: hidden;
      margin: 0.5rem 0;
    }
    .score-fill { height: 100%; }
    .drawer {
      margin-top: 1rem;
      padding-top: 1rem;
      border-top: 1px solid var(--card-border);
      font-size: 0.85rem;
    }
    .evidence-item {
      background: #0f172a;
      border-left: 3px solid var(--accent);
      padding: 0.6rem 0.8rem;
      border-radius: 4px;
      margin-bottom: 0.5rem;
    }
    .evidence-tag { font-weight: 600; font-size: 0.75rem; }
    pre {
      background: #020617;
      padding: 0.5rem;
      border-radius: 4px;
      font-family: monospace;
      font-size: 0.78rem;
      overflow-x: auto;
      margin-top: 0.3rem;
      color: #38bdf8;
    }
    .pill-list { display: flex; flex-wrap: wrap; gap: 0.4rem; margin-top: 0.4rem; }
    .tag-pill {
      background: #0f172a;
      border: 1px solid var(--card-border);
      padding: 0.2rem 0.5rem;
      border-radius: 4px;
      font-size: 0.8rem;
      font-family: monospace;
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>ExtWatch</h1>
      <div class="subtitle">Surveillance défensive et analyse de risque statique &amp; IA pour extensions</div>
    </div>
    <div id="status-tag" class="subtitle">Tableau de bord local</div>
  </header>

  <!-- Upload and Analyze Box -->
  <div class="upload-card">
    <div class="upload-title">
      <span>📦</span> Analyser une nouvelle extension (.zip, .crx, .xpi, .vsix)
    </div>
    <div class="dropzone" id="dropzone" onclick="document.getElementById('file-input').click()">
      <div class="dropzone-icon">📥</div>
      <div style="font-weight: 600; margin-bottom: 0.2rem;">Glissez-déposez une archive d'extension ici, ou cliquez pour parcourir</div>
      <div class="dropzone-text" id="file-name-label">Prend en charge Chrome (MV2/MV3), Firefox XPI et VS Code VSIX</div>
    </div>
    <input type="file" id="file-input" style="display: none;" accept=".zip,.crx,.xpi,.vsix" onchange="handleFileSelected(event)">

    <div class="upload-controls">
      <label class="ai-toggle">
        <input type="checkbox" id="ai-checkbox" checked>
        <span>Générer le rapport avec l'IA locale (Ollama / Qwen2.5-Coder)</span>
        <span class="ai-pill" id="ai-status-pill">Ollama Connecté</span>
      </label>
      <button class="btn" id="upload-btn" onclick="submitUpload()" disabled>Analyser l'extension</button>
    </div>

    <div class="progress-box" id="progress-box">
      <div style="display: flex; align-items: center; gap: 0.6rem;">
        <span id="spinner">⏳</span>
        <span id="progress-text">Analyse statique et sécuritaire en cours...</span>
      </div>
    </div>
  </div>

  <!-- Real-time Report Modal / Card -->
  <div id="report-modal">
    <div class="report-header">
      <div>
        <div class="report-title" id="rep-name">Rapport d'analyse de sécurité</div>
        <div class="subtitle" id="rep-sub">Extension ID &bull; Version</div>
      </div>
      <div>
        <span class="badge" id="rep-badge">RISK</span>
      </div>
    </div>

    <div class="report-section">
      <div class="report-section-title" id="rep-provider">Rapport &amp; Synthèse Explicable</div>
      <div class="alert-narrative" id="rep-narrative">Chargement du rapport...</div>
    </div>

    <div class="report-section" id="rep-hosts-sec" style="display: none;">
      <div class="report-section-title">Destinations Réseau Découvertes dans le Code</div>
      <div class="pill-list" id="rep-hosts"></div>
    </div>

    <div class="report-section" id="rep-perms-sec" style="display: none;">
      <div class="report-section-title">Permissions &amp; Périmètre d'Hôtes</div>
      <div class="pill-list" id="rep-perms"></div>
    </div>

    <div class="report-section" id="rep-findings-sec" style="display: none;">
      <div class="report-section-title">Preuves de Code Statique</div>
      <div id="rep-findings"></div>
    </div>

    <div id="rep-advanced-sec" style="display: none; margin-top: 1rem;">
      <div style="font-weight: 600; margin-bottom: 0.4rem; color: var(--accent);">Intelligence Avancée (Dataflow, Sleeper &amp; Moindre Privilège) :</div>
      <div id="rep-advanced"></div>
    </div>

    <div style="display: flex; justify-content: flex-end; gap: 0.75rem; margin-top: 1rem; flex-wrap: wrap;">
      <button class="btn" style="background: var(--card-bg); border: 1px solid var(--card-border); color: var(--text);" onclick="downloadReport('txt')">Télécharger Rapport (.txt)</button>
      <button class="btn" style="background: var(--card-bg); border: 1px solid var(--accent); color: var(--accent);" onclick="downloadReport('json')">Télécharger JSON</button>
      <button class="btn" onclick="document.getElementById('report-modal').style.display='none'">Fermer le rapport</button>
    </div>
  </div>

  <!-- Summary Stats -->
  <div class="stats-bar">
    <div class="stat-card">
      <div class="stat-val" id="stat-total">-</div>
      <div class="stat-lbl">Extensions Surveillées</div>
    </div>
    <div class="stat-card">
      <div class="stat-val" id="stat-critical" style="color: var(--critical);">-</div>
      <div class="stat-lbl">Alertes Critiques / Élevées</div>
    </div>
    <div class="stat-card">
      <div class="stat-val" id="stat-clean" style="color: var(--low);">-</div>
      <div class="stat-lbl">Extensions Saines / Faible Risque</div>
    </div>
  </div>

  <h2 style="font-size: 1.15rem; color: var(--accent); margin-bottom: 1rem;">Historique &amp; Extensions enregistrées</h2>
  <div class="ext-grid" id="ext-container">
    <div style="color: var(--text-muted);">Chargement des extensions...</div>
  </div>

  <script>
    let selectedFile = null;
    let lastReportData = null;

    function downloadReport(format) {
      if (!lastReportData) return;
      const safeId = (lastReportData.extension_id || "extension").replace(/[^a-zA-Z0-9._-]/g, "_");
      const ver = (lastReportData.version || "0.0").replace(/[^a-zA-Z0-9._-]/g, "_");
      let content = "";
      let mime = "application/json";
      let ext = "json";
      if (format === "txt") {
        mime = "text/plain;charset=utf-8";
        ext = "txt";
        const adv = lastReportData.advanced_analysis || {};
        const chains = (adv.dataflow_chains || []).map(c => `  - [${c.confidence.toUpperCase()}] ${c.chain_type}: ${c.description}`).join("\n");
        const sleepers = (adv.sleeper_signals || []).map(s => `  - [${s.severity.toUpperCase()}] ${s.rule_name} (${s.file}:${s.line}): ${s.description}`).join("\n");
        const pa = adv.privilege_audit ? `Hygiene: ${adv.privilege_audit.hygiene_score}/100 - ${adv.privilege_audit.summary}` : "";
        content = [
          lastReportData.alert_text || lastReportData.summary || "",
          chains ? `\n[DATAFLOW & TAINT CHAINS]\n${chains}` : "",
          sleepers ? `\n[SLEEPER & ANTI-ANALYSIS SIGNALS]\n${sleepers}` : "",
          pa ? `\n[LEAST-PRIVILEGE AUDIT]\n  ${pa}` : "",
        ].filter(Boolean).join("\n");
      } else {
        content = JSON.stringify(lastReportData, null, 2);
      }
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `extwatch-${safeId}-${ver}.${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    }

    function handleFileSelected(event) {
      const file = event.target.files[0];
      if (file) {
        selectedFile = file;
        document.getElementById("file-name-label").innerText = `Fichier sélectionné : ${file.name} (${(file.size / 1024).toFixed(1)} Ko)`;
        document.getElementById("upload-btn").disabled = false;
      }
    }

    // Drag and drop setup
    const dropzone = document.getElementById("dropzone");
    dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer.files.length > 0) {
        selectedFile = e.dataTransfer.files[0];
        document.getElementById("file-name-label").innerText = `Fichier sélectionné : ${selectedFile.name} (${(selectedFile.size / 1024).toFixed(1)} Ko)`;
        document.getElementById("upload-btn").disabled = false;
      }
    });

    async function checkAiStatus() {
      try {
        const res = await fetch("/api/status/ai");
        const data = await res.json();
        const pill = document.getElementById("ai-status-pill");
        if (data.ollama_available) {
          pill.innerText = `Ollama Connecté (${data.model || "qwen2.5-coder"})`;
          pill.style.borderColor = "var(--low)";
          pill.style.color = "var(--low)";
        } else {
          pill.innerText = "Ollama Non Détecté (Repli Expert Actif)";
          pill.style.borderColor = "var(--medium)";
          pill.style.color = "var(--medium)";
        }
      } catch (e) {
        console.error("AI check error", e);
      }
    }

    async function submitUpload() {
      if (!selectedFile) return;

      const btn = document.getElementById("upload-btn");
      const pBox = document.getElementById("progress-box");
      const pText = document.getElementById("progress-text");
      const useAi = document.getElementById("ai-checkbox").checked;

      btn.disabled = true;
      pBox.style.display = "block";
      pText.innerText = useAi ? "Extraction sécurisée, scan statique & génération du rapport IA local..." : "Extraction sécurisée & analyse déterministe en cours...";

      const formData = new FormData();
      formData.append("file", selectedFile);
      formData.append("use_ai", useAi ? "true" : "false");

      try {
        const res = await fetch("/api/upload", {
          method: "POST",
          body: formData,
        });

        if (!res.ok) {
          const err = await res.json();
          throw new Error(err.detail || err.error || "Erreur lors de l'analyse");
        }

        const data = await res.json();
        pBox.style.display = "none";
        btn.disabled = false;
        displayReport(data);
        loadExtensions();
      } catch (err) {
        pBox.style.display = "block";
        pText.innerHTML = `<span style="color: var(--critical);">Échec : ${err.message}</span>`;
        btn.disabled = false;
      }
    }

    function displayReport(data) {
      lastReportData = data;
      const modal = document.getElementById("report-modal");
      modal.style.display = "block";
      window.scrollTo({ top: modal.offsetTop - 40, behavior: "smooth" });

      document.getElementById("rep-name").innerText = data.name || data.extension_id;
      const verText = data.is_update ? `Mise à jour v${data.old_version} ➔ v${data.version}` : `Version initiale v${data.version}`;
      document.getElementById("rep-sub").innerText = `${data.extension_id} • ${verText} • Auteur/Éditeur: ${data.author || data.publisher || "Non spécifié"}`;

      const badge = document.getElementById("rep-badge");
      badge.className = `badge badge-${data.risk_level}`;
      badge.innerText = `${data.risk_level} (${data.score}/100)`;

      const provTitle = data.explainer_provider ? `Rapport de Sécurité [Fournisseur : ${data.explainer_provider.toUpperCase()}]` : "Rapport de Sécurité";
      document.getElementById("rep-provider").innerText = provTitle;
      document.getElementById("rep-narrative").innerText = data.alert_text;

      // Hosts
      const hostsSec = document.getElementById("rep-hosts-sec");
      const hostsEl = document.getElementById("rep-hosts");
      if (data.referenced_hosts && data.referenced_hosts.length > 0) {
        hostsSec.style.display = "block";
        hostsEl.innerHTML = data.referenced_hosts.map(h => `<span class="tag-pill" style="color: var(--accent);">${escapeHtml(h)}</span>`).join("");
      } else {
        hostsSec.style.display = "none";
      }

      // Permissions
      const permsSec = document.getElementById("rep-perms-sec");
      const permsEl = document.getElementById("rep-perms");
      const allPerms = [...(data.permissions || []), ...(data.host_permissions || [])];
      if (allPerms.length > 0) {
        permsSec.style.display = "block";
        permsEl.innerHTML = allPerms.map(p => `<span class="tag-pill">${escapeHtml(p)}</span>`).join("");
      } else {
        permsSec.style.display = "none";
      }

      // Findings
      const findingsSec = document.getElementById("rep-findings-sec");
      const findingsEl = document.getElementById("rep-findings");
      if (data.findings && data.findings.length > 0) {
        findingsSec.style.display = "block";
        findingsEl.innerHTML = data.findings.map(f => `
          <div class="evidence-item">
            <span class="evidence-tag" style="color: var(--accent);">[${escapeHtml(f.severity.toUpperCase())}] ${escapeHtml(f.rule_name)}</span>
            <span style="color: var(--text-muted); float: right;">${escapeHtml(f.file)}:${f.line}</span>
            <div>${escapeHtml(f.description)}</div>
            ${f.excerpt ? `<pre>${escapeHtml(f.excerpt)}</pre>` : ''}
          </div>
        `).join("");
      } else {
        findingsSec.style.display = "none";
      }

      // Advanced Intelligence
      const advSec = document.getElementById("rep-advanced-sec");
      const advEl = document.getElementById("rep-advanced");
      const adv = data.advanced_analysis;
      if (adv) {
        let advHtml = "";
        if (adv.dataflow_chains && adv.dataflow_chains.length > 0) {
          advHtml += `<div style="margin-top:0.5rem; font-weight:600;">Chaînes Source &rarr; Sink (${adv.dataflow_chains.length}) :</div>`;
          advHtml += adv.dataflow_chains.map(c => `
            <div class="evidence-item">
              <span class="evidence-tag" style="color: var(--critical);">[${escapeHtml(c.confidence.toUpperCase())}] ${escapeHtml(c.chain_type)}</span>
              <div>${escapeHtml(c.description)}</div>
            </div>
          `).join("");
        }
        if (adv.sleeper_signals && adv.sleeper_signals.length > 0) {
          advHtml += `<div style="margin-top:0.5rem; font-weight:600;">Logique Dormante &amp; Évasion (${adv.sleeper_signals.length}) :</div>`;
          advHtml += adv.sleeper_signals.map(s => `
            <div class="evidence-item">
              <span class="evidence-tag" style="color: var(--high);">[${escapeHtml(s.severity.toUpperCase())}] ${escapeHtml(s.rule_name)}</span>
              <span style="color: var(--text-muted); float: right;">${escapeHtml(s.file)}:${s.line}</span>
              <div>${escapeHtml(s.description)}</div>
            </div>
          `).join("");
        }
        if (adv.privilege_audit) {
          const pa = adv.privilege_audit;
          advHtml += `<div style="margin-top:0.5rem; font-weight:600;">Audit Moindre Privilège (Hygiène : ${pa.hygiene_score}/100) :</div>`;
          advHtml += `<div class="evidence-item"><div>${escapeHtml(pa.summary)}</div></div>`;
        }
        if (advHtml) {
          advSec.style.display = "block";
          advEl.innerHTML = advHtml;
        } else {
          advSec.style.display = "none";
        }
      } else {
        advSec.style.display = "none";
      }
    }

    async function loadExtensions() {
      try {
        const res = await fetch("/api/extensions");
        const exts = await res.json();
        renderDashboard(exts);
      } catch (err) {
        document.getElementById("ext-container").innerHTML =
          `<div style="color: var(--critical);">Erreur de chargement API : ${err}</div>`;
      }
    }

    function renderDashboard(exts) {
      document.getElementById("stat-total").innerText = exts.length;
      const crit = exts.filter(e => e.risk_level === "CRITICAL" || e.risk_level === "HIGH").length;
      document.getElementById("stat-critical").innerText = crit;
      const clean = exts.filter(e => e.risk_level === "LOW").length;
      document.getElementById("stat-clean").innerText = clean;

      const container = document.getElementById("ext-container");
      if (exts.length === 0) {
        container.innerHTML = `<div style="color: var(--text-muted);">Aucune extension enregistrée. Téléversez-en une ci-dessus pour commencer.</div>`;
        return;
      }

      container.innerHTML = exts.map(e => {
        const score = e.score !== null ? e.score : 0;
        const lvl = e.risk_level || "LOW";
        let color = "var(--low)";
        if (lvl === "CRITICAL") color = "var(--critical)";
        else if (lvl === "HIGH") color = "var(--high)";
        else if (lvl === "MEDIUM") color = "var(--medium)";

        return `
          <div class="card" onclick="toggleDetails('${e.extension_id}')" id="card-${e.extension_id}">
            <div class="card-header">
              <div class="ext-name">${escapeHtml(e.name || e.extension_id)}</div>
              <span class="badge badge-${lvl}">${lvl} (${score})</span>
            </div>
            <div class="ext-meta">
              <span>ID: ${escapeHtml(e.extension_id)}</span> &bull;
              <span>Type: ${escapeHtml(e.kind)}</span> &bull;
              <span>v${escapeHtml(e.latest_version || "0.0")}</span>
            </div>
            <div class="score-meter">
              <div class="score-fill" style="width: ${Math.max(5, score)}%; background: ${color};"></div>
            </div>
            <div class="drawer" id="drawer-${e.extension_id}" style="display: none;">
              Chargement des détails...
            </div>
          </div>
        `;
      }).join("");
    }

    async function toggleDetails(extId) {
      const drawer = document.getElementById(`drawer-${extId}`);
      if (drawer.style.display === "block") {
        drawer.style.display = "none";
        return;
      }
      drawer.style.display = "block";
      try {
        const res = await fetch(`/api/extensions/${encodeURIComponent(extId)}`);
        const data = await res.json();
        const v = data.latest_version;
        if (!v) {
          drawer.innerHTML = "Aucun détail de version.";
          return;
        }
        let html = `<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
          <div><strong>Auteur/Éditeur :</strong> ${escapeHtml(v.publisher || v.author || "Inconnu")}</div>
          <a href="/api/extensions/${encodeURIComponent(extId)}/report" download class="tag-pill" style="text-decoration:none; color:var(--accent); border:1px solid var(--accent);">Télécharger JSON</a>
        </div>`;
        if (v.referenced_hosts && v.referenced_hosts.length > 0) {
          html += `<div style="margin: 0.3rem 0;"><strong>Hôtes réseau :</strong> ${escapeHtml(v.referenced_hosts.join(", "))}</div>`;
        }
        if (v.findings_data && v.findings_data.length > 0) {
          html += `<div style="margin-top: 0.5rem; font-weight: 600;">Preuves statiques (${v.findings_data.length}) :</div>`;
          html += v.findings_data.map(f => `
            <div class="evidence-item">
              <span class="evidence-tag" style="color: var(--accent);">[${escapeHtml(f.severity.toUpperCase())}] ${escapeHtml(f.rule_name)}</span>
              <span style="color: var(--text-muted); float: right;">${escapeHtml(f.file)}:${f.line}</span>
              <div>${escapeHtml(f.description)}</div>
              ${f.excerpt ? `<pre>${escapeHtml(f.excerpt)}</pre>` : ''}
            </div>
          `).join("");
        } else {
          html += `<div style="color: var(--text-muted); margin-top: 0.5rem;">Aucune anomalie de code statique détectée.</div>`;
        }
        drawer.innerHTML = html;
      } catch (err) {
        drawer.innerHTML = `<span style="color: var(--critical);">Échec du chargement : ${err}</span>`;
      }
    }

    function escapeHtml(str) {
      if (!str) return "";
      return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    }

    window.addEventListener("DOMContentLoaded", () => {
      loadExtensions();
      checkAiStatus();
    });
  </script>
</body>
</html>
"""


def create_app(db_path: str | Path = ":memory:") -> FastAPI:
    """Instantiate the FastAPI dashboard app for a given SQLite history database."""
    app = FastAPI(title="ExtWatch Local Dashboard", version="0.1.0")
    store = HistoryStore(db_path)
    rd = RiskDictionary.load()

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return DASHBOARD_HTML

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": "0.1.0"}

    @app.get("/api/status/ai")
    def ai_status() -> dict[str, Any]:
        client = LocalOllamaClient()
        is_avail = client.is_available()
        best_model = client.get_best_model() if is_avail else None
        return {
            "ollama_available": is_avail,
            "model": best_model,
        }

    @app.get("/api/extensions")
    def list_extensions() -> list[dict[str, Any]]:
        return store.list_extensions()

    @app.get("/api/extensions/{extension_id}")
    def get_extension(extension_id: str) -> dict[str, Any]:
        versions = store.list_versions(extension_id)
        if not versions:
            raise HTTPException(status_code=404, detail="Extension not found")

        latest = store.get_latest_version(extension_id)
        return {
            "extension_id": extension_id,
            "version_count": len(versions),
            "versions": [v.version for v in versions],
            "latest_version": {
                "version": latest.version,
                "score": latest.score,
                "risk_level": latest.risk_level,
                "publisher": latest.publisher,
                "author": latest.author,
                "referenced_hosts": latest.referenced_hosts,
                "findings_data": latest.findings_data,
            } if latest else None,
        }

    @app.get("/api/extensions/{extension_id}/report")
    def download_extension_report(extension_id: str) -> JSONResponse:
        latest = store.get_latest_version(extension_id)
        if not latest:
            raise HTTPException(status_code=404, detail="Extension not found")
        payload = {
            "extension_id": extension_id,
            "version": latest.version,
            "score": latest.score,
            "risk_level": latest.risk_level,
            "publisher": latest.publisher,
            "author": latest.author,
            "referenced_hosts": latest.referenced_hosts,
            "findings": latest.findings_data,
        }
        safe_id = "".join(c if c.isalnum() or c in "._-" else "_" for c in extension_id)
        return JSONResponse(
            content=payload,
            headers={"Content-Disposition": f'attachment; filename="extwatch-{safe_id}-{latest.version}.json"'},
        )

    @app.post("/api/upload")
    async def upload_extension(
        request: Request,
        file: Optional[UploadFile] = File(None),
        use_ai: Optional[str] = Form(None),
    ) -> dict[str, Any]:
        """Upload and analyze an extension package (.zip, .crx, .xpi, .vsix)."""
        temp_dir = Path(tempfile.mkdtemp(prefix="extwatch-upload-"))
        try:
            # Handle UploadFile or raw body fallback
            filename = "package.zip"
            if file is not None:
                filename = file.filename or "package.zip"
                content = await file.read()
            else:
                content = await request.body()
                filename = request.query_params.get("filename", "package.zip")

            if not content:
                raise HTTPException(status_code=400, detail="Fichier d'extension vide ou manquant.")

            temp_file = temp_dir / filename
            temp_file.write_bytes(content)

            ai_flag = False
            if use_ai is not None:
                ai_flag = use_ai.lower() in ("true", "1", "yes")
            elif request.query_params.get("use_ai"):
                ai_flag = request.query_params.get("use_ai").lower() in ("true", "1", "yes")

            exp = HybridExplainer(use_ai=ai_flag)

            with unpack(temp_file) as pkg:
                manifest = load_manifest(pkg)
                code_res = analyze_package(pkg)
                adv_res = analyze_advanced(pkg, manifest, code_res)

                ext_id = manifest.extension_id or manifest.name or Path(filename).stem
                prev_stored = store.get_latest_version(ext_id)

                m_diff = None
                code_diff = None
                if prev_stored and prev_stored.version != manifest.version:
                    old_m = prev_stored.to_manifest()
                    old_c = prev_stored.to_code_analysis()
                    m_diff = diff_manifests(old_m, manifest, dictionary=rd)
                    code_diff = diff_code_analysis(old_c, code_res)

                risk_score = calculate_risk_score(
                    manifest_diff=m_diff,
                    code_diff=code_diff,
                    current_code_analysis=code_res,
                    advanced_analysis=adv_res,
                )

                assessment = build_structured_assessment(
                    extension_id=ext_id,
                    new_version=manifest.version or "0.0",
                    old_version=prev_stored.version if prev_stored else None,
                    risk_score=risk_score,
                    manifest_diff=m_diff,
                    code_diff=code_diff,
                )

                alert_res = exp.explain(assessment)

                store.record_version(
                    manifest=manifest,
                    code_result=code_res,
                    package_sha256=pkg.package_sha256,
                    package_size=pkg.package_size,
                    score=risk_score.score,
                    risk_level=risk_score.risk_level,
                    extension_id=ext_id,
                )

                perms_list = list(manifest.permissions) if manifest.permissions else []

                return {
                    "success": True,
                    "extension_id": ext_id,
                    "name": manifest.name or ext_id,
                    "version": manifest.version or "0.0",
                    "old_version": prev_stored.version if prev_stored else None,
                    "is_update": prev_stored is not None,
                    "score": risk_score.score,
                    "risk_level": risk_score.risk_level,
                    "is_alert": risk_score.is_alert,
                    "summary": risk_score.summary,
                    "publisher": manifest.publisher,
                    "author": manifest.author,
                    "permissions": perms_list,
                    "host_permissions": list(manifest.host_permissions),
                    "referenced_hosts": sorted(code_res.referenced_hosts),
                    "findings": [f.to_dict() for f in code_res.findings],
                    "advanced_analysis": adv_res.to_dict(),
                    "alert_text": alert_res.alert_text,
                    "explainer_provider": alert_res.provider,
                    "is_validated": alert_res.is_validated,
                }
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Erreur d'analyse de l'archive: {exc}")
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    return app


def run_dashboard(db_path: str | Path, host: str = "127.0.0.1", port: int = 8000) -> None:
    """Launch the dashboard web server via uvicorn."""
    import uvicorn
    app = create_app(db_path)
    print(f"Starting ExtWatch Dashboard on http://{host}:{port} (Database: {db_path})")
    uvicorn.run(app, host=host, port=port, log_level="info")
