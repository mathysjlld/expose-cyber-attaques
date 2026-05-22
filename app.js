// Initialisation des données de cookies simulées
try {
  document.cookie = "SessionID=AdminSecretCookie_xyz987; path=/";
  document.cookie = "UserRole=Administrateur; path=/";
} catch (e) {
  console.log("Impossible de définir les cookies locaux (normal sur protocole file://)");
}

// Intercepteur de requêtes HTTP malveillantes simulées (pour rendre la démo XSS ultra-réaliste)
(function() {
  // 1. Intercepter fetch()
  const originalFetch = window.fetch;
  window.fetch = function(input, init) {
    const url = typeof input === 'string' ? input : (input && input.url);
    if (url && (url.includes('localhost:4444') || url.includes('attacker') || url.includes('cookie'))) {
      if (window.logAttacker) {
        window.logAttacker(`📡 [HTTP Fetch] Requête reçue : GET ${decodeURIComponent(url)}`, "success");
      }
      return Promise.resolve(new Response(JSON.stringify({ status: "captured" }), { status: 200 }));
    }
    return originalFetch.apply(this, arguments);
  };

  // 2. Intercepter les balises IMG créées via new Image()
  const originalImageSrcDescriptor = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, 'src');
  if (originalImageSrcDescriptor) {
    Object.defineProperty(HTMLImageElement.prototype, 'src', {
      set: function(val) {
        if (val && (val.includes('localhost:4444') || val.includes('attacker') || val.includes('cookie'))) {
          if (window.logAttacker) {
            window.logAttacker(`📡 [Image Beacon] Requête exfiltrée : GET ${decodeURIComponent(val)}`, "success");
          }
        }
        originalImageSrcDescriptor.set.call(this, val);
      },
      get: function() {
        return originalImageSrcDescriptor.get.call(this);
      }
    });
  }

  // 3. MutationObserver pour surveiller l'insertion d'éléments IMG/SCRIPT suspectes dans le DOM
  const observer = new MutationObserver((mutations) => {
    mutations.forEach(mutation => {
      mutation.addedNodes.forEach(node => {
        if (node.tagName === 'IMG' || node.tagName === 'SCRIPT') {
          const src = node.src;
          if (src && (src.includes('localhost:4444') || src.includes('attacker') || src.includes('cookie'))) {
            if (window.logAttacker) {
              window.logAttacker(`📡 [DOM Tag ${node.tagName}] Requête détectée : GET ${decodeURIComponent(src)}`, "success");
            }
          }
        }
        if (node.querySelectorAll) {
          node.querySelectorAll('img, script').forEach(el => {
            const src = el.src;
            if (src && (src.includes('localhost:4444') || src.includes('attacker') || src.includes('cookie'))) {
              if (window.logAttacker) {
                window.logAttacker(`📡 [DOM Tag ${el.tagName}] Requête détectée : GET ${decodeURIComponent(src)}`, "success");
              }
            }
          });
        }
      });
    });
  });

  // Démarrer l'observation dès que le DOM est disponible
  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
  } else {
    window.addEventListener('DOMContentLoaded', () => {
      observer.observe(document.body, { childList: true, subtree: true });
    });
  }
})();


// ----------------------------------------------------
// SIMULATION DE BASE DE DONNÉES D'UTILISATEURS
// ----------------------------------------------------
const defaultUsers = [
  { username: "Alice_Dev", email: "alice@company.local", bio: "Développeuse Front-End. J'adore CSS !" },
  { username: "Bob_Sec", email: "bob@company.local", bio: "Analyste SOC junior. Veille permanente." }
];

let vulnUsers = [...defaultUsers];
let secureUsers = [...defaultUsers];

// ----------------------------------------------------
// CODE SOURCE POUR LE COMPARATEUR (Coloration Syntaxique)
// ----------------------------------------------------
const codeJS = {
  vuln: `<span class="c-comment">// --- INSCRIPTION VULNÉRABLE (INSECURE) ---</span>
<span class="c-kw">const</span> vulnForm = document.getElementById(<span class="c-str">'form-vuln'</span>);

vulnForm.addEventListener(<span class="c-str">'submit'</span>, (e) => {
  <span class="c-kw">const</span> username = document.getElementById(<span class="c-str">'vuln-username'</span>).value;
  <span class="c-kw">const</span> email = document.getElementById(<span class="c-str">'vuln-email'</span>).value;
  <span class="c-kw">const</span> bio = document.getElementById(<span class="c-str">'vuln-bio'</span>).value;
  
  <span class="c-comment">// Ajout dans le tableau simulé</span>
  vulnUsers.push({ username, email, bio });
  
  <span class="c-comment">// Rendu vulnérable de la liste</span>
  renderVulnUsers();
});

<span class="c-kw">function</span> renderVulnUsers() {
  <span class="c-kw">const</span> tbody = document.getElementById(<span class="c-str">'vuln-users-list'</span>);
  tbody.innerHTML = <span class="c-str">''</span>; 
  
  vulnUsers.forEach(user => {
    <span class="c-kw">const</span> row = document.createElement(<span class="c-str">'tr'</span>);
    <span class="c-comment">// VULNÉRABILITÉ : Utilisation de innerHTML sur des entrées utilisateur non échappées</span>
<span class="c-vuln-mark">    row.innerHTML = \`
      &lt;td&gt;\${user.username}&lt;/td&gt;
      &lt;td&gt;\${user.email}&lt;/td&gt;
      &lt;td class="user-bio-display"\&gt;\${user.bio}&lt;/td&gt;
    \`;</span>
    tbody.appendChild(row);
  });
}`,
  secure: `<span class="c-comment">// --- INSCRIPTION SÉCURISÉE (SECURE) ---</span>
<span class="c-kw">const</span> secureForm = document.getElementById(<span class="c-str">'form-secure'</span>);

secureForm.addEventListener(<span class="c-str">'submit'</span>, (e) => {
  <span class="c-comment">// Récupération des entrées</span>
  <span class="c-kw">const</span> username = document.getElementById(<span class="c-str">'secure-username'</span>).value;
  <span class="c-kw">const</span> email = document.getElementById(<span class="c-str">'secure-email'</span>).value;
  <span class="c-kw">const</span> bio = document.getElementById(<span class="c-str">'secure-bio'</span>).value;

  <span class="c-comment">// 1. Validation de la longueur</span>
  <span class="c-kw">if</span> (username.length > 15 || bio.length > 100) {
    alert(<span class="c-str">"Erreur : Taille dépassée"</span>);
    <span class="c-kw">return</span>;
  }

  <span class="c-comment">// 2. Validation par Expression Régulière (Regex)</span>
  <span class="c-kw">const</span> usernameRegex = <span class="c-func">/^[a-zA-Z0-9_]+$/</span>;
  <span class="c-kw">if</span> (!usernameRegex.test(username)) {
    alert(<span class="c-str">"Caractères non autorisés dans le pseudo !"</span>);
    <span class="c-kw">return</span>;
  }

  <span class="c-comment">// Ajout dans le tableau simulé</span>
  secureUsers.push({ username, email, bio });
  
  <span class="c-comment">// Rendu sécurisé de la liste</span>
  renderSecureUsers();
});

<span class="c-kw">function</span> renderSecureUsers() {
  <span class="c-kw">const</span> tbody = document.getElementById(<span class="c-str">'secure-users-list'</span>);
  tbody.innerHTML = <span class="c-str">''</span>; 
  
  secureUsers.forEach(user => {
    <span class="c-kw">const</span> row = document.createElement(<span class="c-str">'tr'</span>);
    
    <span class="c-comment">// SÉCURISATION 1 : Création explicite des cellules du tableau</span>
    <span class="c-kw">const</span> tdName = document.createElement(<span class="c-str">'td'</span>);
    <span class="c-kw">const</span> tdEmail = document.createElement(<span class="c-str">'td'</span>);
    <span class="c-kw">const</span> tdBio = document.createElement(<span class="c-str">'td'</span>);
    
    <span class="c-comment">// SÉCURISATION 2 : Utilisation exclusive de textContent au lieu de innerHTML</span>
<span class="c-secure-mark">    tdName.textContent = user.username;
    tdEmail.textContent = user.email;
    tdBio.textContent = user.bio;</span>
    
    row.appendChild(tdName);
    row.appendChild(tdEmail);
    row.appendChild(tdBio);
    tbody.appendChild(row);
  });
}`
};

const codeHTML = {
  vuln: `<span class="c-comment">&lt;!-- Formulaire Vulnérable --&gt;</span>
&lt;<span class="c-tag">input</span> <span class="c-attr">type</span>=<span class="c-str">"text"</span> <span class="c-attr">id</span>=<span class="c-str">"vuln-username"</span>&gt;
&lt;<span class="c-tag">input</span> <span class="c-attr">type</span>=<span class="c-str">"text"</span> <span class="c-attr">id</span>=<span class="c-str">"vuln-email"</span>&gt;
&lt;<span class="c-tag">textarea</span> <span class="c-attr">id</span>=<span class="c-str">"vuln-bio"</span>&gt;&lt;/<span class="c-tag">textarea</span>&gt;

<span class="c-comment">&lt;!-- Rendu vulnérable par injection directe dans le DOM --&gt;</span>
<span class="c-vuln-mark">&lt;tbody id="vuln-users-list"&gt;&lt;/tbody&gt;</span>`,
  secure: `<span class="c-comment">&lt;!-- Formulaire Sécurisé --&gt;</span>
<span class="c-comment">&lt;!-- Utilisation d'attributs HTML5 pour limiter les longueurs et formats --&gt;</span>
&lt;<span class="c-tag">input</span> <span class="c-attr">type</span>=<span class="c-str">"text"</span> 
       <span class="c-attr">id</span>=<span class="c-str">"secure-username"</span> 
<span class="c-secure-mark">       maxlength="15" 
       pattern="[a-zA-Z0-9_]+" </span>
       <span class="c-attr">title</span>=<span class="c-str">"Lettres, chiffres et underscores uniquement"</span>&gt;

&lt;<span class="c-tag">input</span> <span class="c-attr">type</span>=<span class="c-str">"email"</span> 
       <span class="c-attr">id</span>=<span class="c-str">"secure-email"</span>&gt;

&lt;<span class="c-tag">textarea</span> <span class="c-attr">id</span>=<span class="c-str">"secure-bio"</span> 
<span class="c-secure-mark">          maxlength="100"</span>&gt;&lt;/<span class="c-tag">textarea</span>&gt;

<span class="c-comment">&lt;!-- Rendu sécurisé par des éléments créés dynamiquement --&gt;</span>
<span class="c-secure-mark">&lt;tbody id="secure-users-list"&gt;&lt;/tbody&gt;</span>`
};

// ----------------------------------------------------
// UTILS & TOASTS
// ----------------------------------------------------
function showToast(message) {
  const toast = document.getElementById('toast');
  toast.textContent = message;
  toast.classList.add('show');
  setTimeout(() => {
    toast.classList.remove('show');
  }, 2000);
}

// Bouton copier
document.querySelectorAll('.btn-copy').forEach(btn => {
  btn.addEventListener('click', () => {
    const targetId = btn.getAttribute('data-target');
    const codeEl = document.getElementById(targetId);
    
    // Décoder les entités HTML pour la copie
    const dummy = document.createElement('textarea');
    dummy.innerHTML = codeEl.innerHTML;
    const textToCopy = dummy.value;

    navigator.clipboard.writeText(textToCopy).then(() => {
      showToast("Payload copié avec succès !");
    }).catch(err => {
      console.error("Erreur de copie", err);
    });
  });
});

// ----------------------------------------------------
// LOGIQUE DE NAVIGATION (TABS)
// ----------------------------------------------------
const navButtons = document.querySelectorAll('.nav-btn, #nav-logo-btn');
const tabContents = document.querySelectorAll('.tab-content');

function switchTab(tabId) {
  tabContents.forEach(content => {
    content.classList.remove('active');
  });
  navButtons.forEach(btn => {
    btn.classList.remove('active');
  });

  const activeContent = document.getElementById(tabId);
  if (activeContent) {
    activeContent.classList.add('active');
  }

  const activeBtn = document.querySelector(`.nav-btn[data-tab="${tabId}"]`);
  if (activeBtn) {
    activeBtn.classList.add('active');
  }
}

navButtons.forEach(btn => {
  btn.addEventListener('click', (e) => {
    const tabId = btn.getAttribute('data-tab') || 'tab-theory';
    switchTab(tabId);
  });
});

// ----------------------------------------------------
// LAB VULNÉRABLE (HACK SANDBOX)
// ----------------------------------------------------
const formVuln = document.getElementById('form-vuln');
const vulnUsersList = document.getElementById('vuln-users-list');
const attackerConsole = document.getElementById('attacker-console');
const attackerLed = document.getElementById('attacker-led');

// Fonction pour simuler l'exécution forcée des balises <script>
function runScriptTagsInString(str) {
  if (!str) return;
  const container = document.createElement('div');
  container.innerHTML = str;
  const scripts = container.querySelectorAll('script');
  scripts.forEach(script => {
    try {
      const execScript = document.createElement('script');
      execScript.textContent = script.textContent;
      document.body.appendChild(execScript);
      execScript.remove();
    } catch (e) {
      console.error("Erreur d'exécution du script XSS : ", e);
    }
  });
}

function renderVulnUsers() {
  if (!vulnUsersList) return;
  vulnUsersList.innerHTML = '';
  vulnUsers.forEach(user => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${user.username}</td>
      <td>${user.email}</td>
      <td class="user-bio-display">${user.bio}</td>
    `;
    vulnUsersList.appendChild(tr);
    runScriptTagsInString(user.bio);
    runScriptTagsInString(user.username);
  });
}

if (formVuln) {
  formVuln.addEventListener('submit', () => {
    const usernameEl = document.getElementById('vuln-username');
    const emailEl = document.getElementById('vuln-email');
    const bioEl = document.getElementById('vuln-bio');
    if (!usernameEl || !emailEl || !bioEl) return;

    const username = usernameEl.value;
    const email = emailEl.value;
    const bio = bioEl.value;

    vulnUsers.push({ username, email, bio });
    renderVulnUsers();
    formVuln.reset();
    showToast("Inscription enregistrée (sans sécurité) !");
  });
}

// ----------------------------------------------------
// SIMULATION DE CONSOLE DE L'ATTAQUANT
// ----------------------------------------------------
function logAttacker(text, type = 'neutral') {
  if (!attackerConsole || !attackerLed) return;
  attackerLed.classList.add('active');
  const line = document.createElement('div');
  line.classList.add('console-line', type);
  const time = new Date().toLocaleTimeString();
  line.textContent = `[${time}] ${text}`;
  attackerConsole.appendChild(line);
  attackerConsole.scrollTop = attackerConsole.scrollHeight;
}
window.logAttacker = logAttacker;

const clearConsoleBtn = document.getElementById('clear-console-btn');
if (clearConsoleBtn) {
  clearConsoleBtn.addEventListener('click', () => {
    if (attackerConsole) {
      attackerConsole.innerHTML = '<div class="console-line neutral">[+] En attente de connexions XSS sur le port 4444...</div>';
    }
    if (attackerLed) {
      attackerLed.classList.remove('active');
    }
  });
}

// Fonctions injectables par XSS simulées
window.stealCookie = function(customCookie) {
  const currentCookie = customCookie || document.cookie || "SessionID=AdminSecretCookie_xyz987; UserRole=Administrateur";
  logAttacker("🔥 ALERTE XSS : Connexion distante reçue !", "success");
  logAttacker(`📡 Payload exécuté par le navigateur de la victime.`, "neutral");
  logAttacker(`🔑 Données exfiltrées : ${currentCookie}`, "success");
  showToast("🚨 Alerte XSS : Cookie volé et envoyé au terminal attaquant !");
};

window.defaceSite = function() {
  logAttacker("🎨 ALERTE XSS : Commande de Defacing reçue.", "success");
  logAttacker("⚡ Injection d'un style CSS malveillant...", "neutral");
  
  const defacingBanner = document.getElementById('defacing-banner');
  if (defacingBanner) defacingBanner.style.display = 'block';
  document.body.style.backgroundImage = 'radial-gradient(circle, #3a0808 0%, #0a0404 100%)';
  document.body.style.filter = 'hue-rotate(290deg)';
  
  const headers = document.querySelectorAll('h1, h2, h3, .logo-icon');
  headers.forEach(h => {
    h.style.color = '#ff3838';
    h.style.textShadow = '0 0 10px #ff3838';
  });
  
  logAttacker("💀 Le site a été dégradé avec succès !", "success");
  showToast("🚨 Alerte XSS : Site piraté (Defacing) !");
};

const resetDefacingBtn = document.getElementById('reset-defacing-btn');
if (resetDefacingBtn) {
  resetDefacingBtn.addEventListener('click', () => {
    const defacingBanner = document.getElementById('defacing-banner');
    if (defacingBanner) defacingBanner.style.display = 'none';
    document.body.style.backgroundImage = 'none';
    document.body.style.backgroundColor = 'var(--bg-primary)';
    document.body.style.filter = 'none';
    
    const headers = document.querySelectorAll('h1, h2, h3');
    headers.forEach(h => {
      h.style.color = '';
      h.style.textShadow = '';
    });
    
    const logoIcon = document.querySelector('.logo-icon');
    if (logoIcon) {
      logoIcon.style.color = '';
      logoIcon.style.textShadow = '';
    }
    
    logAttacker("🔄 Site réinitialisé par l'administrateur.", "neutral");
    showToast("Site réinitialisé en mode normal.");
  });
}

// ----------------------------------------------------
// LAB SÉCURISÉ (LAYERED PROTECTION)
// ----------------------------------------------------
const formSecure = document.getElementById('form-secure');
const secureUsersList = document.getElementById('secure-users-list');

// Inputs sécurisés
const secureUsernameInput = document.getElementById('secure-username');
const secureEmailInput = document.getElementById('secure-email');
const secureBioInput = document.getElementById('secure-bio');

// Span d'erreurs
const secureUsernameError = document.getElementById('secure-username-error');
const secureEmailError = document.getElementById('secure-email-error');
const secureBioError = document.getElementById('secure-bio-error');

function validateSecureInputs() {
  if (!secureUsernameInput || !secureBioInput) return false;
  let isValid = true;
  
  // Validation Pseudo : Alphanumérique uniquement
  const username = secureUsernameInput.value.trim();
  const usernameRegex = /^[a-zA-Z0-9_]+$/;
  
  if (username.length === 0) {
    if (secureUsernameError) {
      secureUsernameError.textContent = "Le nom d'utilisateur est requis.";
      secureUsernameError.style.display = 'block';
    }
    isValid = false;
  } else if (username.length > 15) {
    if (secureUsernameError) {
      secureUsernameError.textContent = "Le pseudo ne doit pas dépasser 15 caractères.";
      secureUsernameError.style.display = 'block';
    }
    isValid = false;
  } else if (!usernameRegex.test(username)) {
    if (secureUsernameError) {
      secureUsernameError.textContent = "Caractères invalides ! Seuls lettres, chiffres et underscores (_) sont autorisés.";
      secureUsernameError.style.display = 'block';
    }
    isValid = false;
  } else {
    if (secureUsernameError) secureUsernameError.style.display = 'none';
  }

  // Validation Bio : max 100 caractères, pas de chevrons suspects
  const bio = secureBioInput.value;
  if (bio.length > 100) {
    if (secureBioError) {
      secureBioError.textContent = "La biographie ne doit pas dépasser 100 caractères.";
      secureBioError.style.display = 'block';
    }
    isValid = false;
  } else if (bio.includes('<') || bio.includes('>')) {
    if (secureBioError) {
      secureBioError.textContent = "Caractères '<' ou '>' interdits par le filtre WAF client !";
      secureBioError.style.display = 'block';
    }
    isValid = false;
  } else {
    if (secureBioError) secureBioError.style.display = 'none';
  }

  return isValid;
}

if (secureUsernameInput) secureUsernameInput.addEventListener('input', validateSecureInputs);
if (secureBioInput) secureBioInput.addEventListener('input', validateSecureInputs);

function renderSecureUsers() {
  if (!secureUsersList) return;
  secureUsersList.innerHTML = '';
  secureUsers.forEach(user => {
    const tr = document.createElement('tr');
    
    const tdUser = document.createElement('td');
    const tdEmail = document.createElement('td');
    const tdBio = document.createElement('td');
    
    tdUser.textContent = user.username;
    tdEmail.textContent = user.email;
    tdBio.textContent = user.bio;
    
    tr.appendChild(tdUser);
    tr.appendChild(tdEmail);
    tr.appendChild(tdBio);
    
    secureUsersList.appendChild(tr);
  });
}

if (formSecure) {
  formSecure.addEventListener('submit', () => {
    if (!validateSecureInputs()) {
      showToast("⚠️ Formulaire non valide. Inscription bloquée !");
      return;
    }
    if (!secureUsernameInput || !secureEmailInput || !secureBioInput) return;

    const username = secureUsernameInput.value;
    const email = secureEmailInput.value;
    const bio = secureBioInput.value;

    secureUsers.push({ username, email, bio });
    renderSecureUsers();
    
    formSecure.reset();
    showToast("🛡️ Inscription sécurisée validée et enregistrée !");
  });
}

// ----------------------------------------------------
// LOGIQUE COMPARATEUR DE CODE
// ----------------------------------------------------
const codeSelJS = document.getElementById('code-sel-js');
const codeSelHTML = document.getElementById('code-sel-html');
const codeDisplayVuln = document.getElementById('code-display-vuln');
const codeDisplaySecure = document.getElementById('code-display-secure');

function renderComparator(type) {
  if (!codeDisplayVuln || !codeDisplaySecure) return;
  if (type === 'js') {
    if (codeSelJS) codeSelJS.classList.add('active');
    if (codeSelHTML) codeSelHTML.classList.remove('active');
    codeDisplayVuln.innerHTML = codeJS.vuln;
    codeDisplaySecure.innerHTML = codeJS.secure;
  } else {
    if (codeSelJS) codeSelJS.classList.remove('active');
    if (codeSelHTML) codeSelHTML.classList.add('active');
    codeDisplayVuln.innerHTML = codeHTML.vuln;
    codeDisplaySecure.innerHTML = codeHTML.secure;
  }
}

if (codeSelJS) codeSelJS.addEventListener('click', () => renderComparator('js'));
if (codeSelHTML) codeSelHTML.addEventListener('click', () => renderComparator('html'));

// ----------------------------------------------------
// INITIALISATION DE LA PAGE (SÉCURISÉE CONTRE LES RACE CONDITIONS)
// ----------------------------------------------------
function initPage() {
  renderVulnUsers();
  renderSecureUsers();
  renderComparator('js');
}

if (document.readyState === 'loading') {
  window.addEventListener('DOMContentLoaded', initPage);
} else {
  initPage();
}

