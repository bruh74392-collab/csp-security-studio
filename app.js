// App State
let state = {
  directives: {
    'default-src': { presets: ["'self'"], custom: '' },
    'script-src': { presets: ["'self'"], custom: '' },
    'style-src': { presets: ["'self'"], custom: '' },
    'connect-src': { presets: ["'self'"], custom: '' }
  },
  compiledCsp: ''
};

// DOM Elements
const presetsChks = document.querySelectorAll('.csp-preset');
const customInputs = document.querySelectorAll('.csp-custom-input');

const auditStatus = document.getElementById('audit-status');
const auditDetails = document.getElementById('audit-details');
const codeOutput = document.getElementById('code-output');

const btnCopy = document.getElementById('btn-copy');
const copyToast = document.getElementById('copy-toast');
const githubLink = document.getElementById('github-link');

// Set GitHub Link dynamically
if (window.location.hostname !== 'localhost' && window.location.hostname !== '127.0.0.1') {
  const parts = window.location.pathname.split('/');
  if (parts.length >= 2) {
    const repoName = parts[1];
    githubLink.href = `https://github.com/${window.location.hostname.split('.')[0]}/${repoName}`;
  }
}

// Initialize
initListeners();
processCspStudio();

function initListeners() {
  // Preset checkboxes changes
  presetsChks.forEach(chk => {
    chk.addEventListener('change', () => {
      const dir = chk.dataset.dir;
      const val = chk.value;
      
      if (chk.checked) {
        if (!state.directives[dir].presets.includes(val)) {
          state.directives[dir].presets.push(val);
        }
      } else {
        state.directives[dir].presets = state.directives[dir].presets.filter(p => p !== val);
      }
      
      processCspStudio();
    });
  });

  // Custom text inputs changes
  customInputs.forEach(input => {
    input.addEventListener('input', (e) => {
      const dir = input.dataset.dir;
      state.directives[dir].custom = e.target.value.trim();
      processCspStudio();
    });
  });

  btnCopy.addEventListener('click', copyCspHeaderCode);
}

// Main compiler pipeline
function processCspStudio() {
  // 1. Compile Header value
  state.compiledCsp = compileCspHeaderString();
  codeOutput.textContent = `Content-Security-Policy: ${state.compiledCsp}`;
  
  // 2. Run Auditor
  runSecurityAudit();
}

function compileCspHeaderString() {
  const parts = [];
  
  Object.keys(state.directives).forEach(dir => {
    const dObj = state.directives[dir];
    const sources = [...dObj.presets];
    
    if (dObj.custom) {
      // Split by spaces and add custom sources
      const customSources = dObj.custom.split(/\s+/).filter(s => s.length > 0);
      sources.push(...customSources);
    }
    
    if (sources.length > 0) {
      parts.push(`${dir} ${sources.join(' ')}`);
    }
  });
  
  return parts.length > 0 ? parts.join('; ') + ';' : '';
}

// Audit rules checks
function runSecurityAudit() {
  auditDetails.innerHTML = '';
  const warnings = [];
  
  const d = state.directives;
  
  // Rule 1: check missing default-src
  if (d['default-src'].presets.length === 0 && !d['default-src'].custom) {
    warnings.push({
      level: 'high',
      msg: 'Missing default-src fallback: When directives are omitted, browser defaults to unrestricted loading.',
      dir: 'default-src'
    });
  }
  
  // Rule 2: check unsafe-inline in script-src
  if (d['script-src'].presets.includes("'unsafe-inline'")) {
    warnings.push({
      level: 'high',
      msg: "Script source contains 'unsafe-inline': Allows execution of inline script elements, increasing XSS injection vulnerability risk.",
      dir: 'script-src'
    });
  }

  // Rule 3: check unsafe-eval in script-src
  if (d['script-src'].presets.includes("'unsafe-eval'")) {
    warnings.push({
      level: 'med',
      msg: "Script source contains 'unsafe-eval': Allows dynamic execution strings parser (eval, setTimeout), bypassing security filters.",
      dir: 'script-src'
    });
  }

  // Rule 4: check connect-src wildcard
  if (d['connect-src'].presets.includes('*') || d['connect-src'].custom.includes('*')) {
    warnings.push({
      level: 'med',
      msg: 'Connect source contains wildcard (*): Allows script fetch APIs to send data back to any external domain.',
      dir: 'connect-src'
    });
  }

  // Rule 5: check style-src unsafe-inline
  if (d['style-src'].presets.includes("'unsafe-inline'")) {
    warnings.push({
      level: 'med',
      msg: "Style source contains 'unsafe-inline': Allows inline styling rules blocks, which might be abused in CSS-injection attacks.",
      dir: 'style-src'
    });
  }

  // Render warnings list
  if (warnings.length === 0) {
    auditStatus.className = 'audit-status-wrapper secure';
    auditStatus.innerHTML = '<span class="status-icon">🛡️</span><span class="status-msg">Strong CSP Policy: No critical risks found.</span>';
    
    auditDetails.innerHTML = `
      <div class="warning-item item-secure">
        <strong>Perfect:</strong> Directives restrict sources to trusted limits. XSS surface area minimized.
      </div>
    `;
  } else {
    // Check if there is any high warning
    const hasHigh = warnings.some(w => w.level === 'high');
    
    if (hasHigh) {
      auditStatus.className = 'audit-status-wrapper danger';
      auditStatus.innerHTML = `<span class="status-icon">🚨</span><span class="status-msg">High Risk Policy: Found XSS vulnerabilities.</span>`;
    } else {
      auditStatus.className = 'audit-status-wrapper warning';
      auditStatus.innerHTML = `<span class="status-icon">⚠️</span><span class="status-msg">Medium Risk Policy: Minor vulnerabilities detected.</span>`;
    }
    
    // Draw list
    warnings.forEach(w => {
      const el = document.createElement('div');
      el.className = `warning-item ${w.level === 'high' ? 'item-high' : 'item-med'}`;
      el.innerHTML = `
        <strong style="text-transform: uppercase;">[${w.level}]</strong>
        <span style="font-family: monospace; font-size: 0.75rem; color: var(--accent-secondary); margin-left: 0.25rem;">${w.dir}</span>: 
        ${w.msg}
      `;
      auditDetails.appendChild(el);
    });
  }
}

function copyCspHeaderCode() {
  if (state.compiledCsp) {
    const fullHeader = `Content-Security-Policy: ${state.compiledCsp}`;
    navigator.clipboard.writeText(fullHeader).then(() => {
      copyToast.classList.add('show');
      setTimeout(() => {
        copyToast.classList.remove('show');
      }, 2500);
    });
  }
}
