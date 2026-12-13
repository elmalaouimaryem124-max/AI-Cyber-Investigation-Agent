const { JSDOM } = require("jsdom");
const B = "http://127.0.0.1:8123/";
const sleep = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  const errors = [];
  const dom = await JSDOM.fromURL(B, { runScripts: "dangerously", resources: "usable", pretendToBeVisual: true,
    beforeParse(w) { w.fetch = (u, o) => fetch(new URL(u, B).href, o); w.alert = m => errors.push("alert:" + m); w.addEventListener("error", e => errors.push("js:" + e.message)); } });
  const w = dom.window, d = w.document, $ = s => d.querySelector(s), $$ = s => [...d.querySelectorAll(s)];
  const until = async (f, ms = 8000) => { const t = Date.now(); while (Date.now() - t < ms) { try { if (f()) return true; } catch (e) {} await sleep(100); } return false; };
  const ok = (c, m) => console.log((c ? "OK   " : "FAIL ") + m);
  ok(await until(() => $$("#scenario option").length === 5), "formulaire : 4 scénarios + personnalisé");
  ok($("#eng-claude").disabled === true, "moteur Claude désactivé sans clé");
  $("#scenario").value = "s2_bruteforce"; $("#scenario").dispatchEvent(new w.Event("change"));
  $("#go").click();
  ok(await until(() => /Enquête terminée/.test($(".banner strong")?.textContent || "")), "bannière : Enquête terminée");
  ok($$(".ev").length === 4, "chronologie : " + $$(".ev").length + " événements");
  ok($$(".feed .row").length >= 10, "activité de l'agent : " + $$(".feed .row").length + " lignes");
  ok($$(".act button.primary").length === 1, "bouton Approuver présent");
  ok(/T1110\.001/.test($(".tl").textContent), "technique T1110.001 affichée");
  ok(!/\[object /.test(d.body.textContent), "aucun texte [object ...] parasite");
  ok($$("#results button.chip").length > 5, "pastilles de preuve : " + $$("#results button.chip").length);
  // preuve
  $$("button.chip")[0].click(); ok(await until(() => /Événement de log|Indicateur|Base de connaissances/.test($("#dlgB").textContent)), "tiroir de preuve chargé");
  ok(/log-/.test($("#dlgT").textContent), "preuve affichée : " + $("#dlgT").textContent);
  $("#dlgX").click();
  // validation humaine
  $(".act button.primary").click();
  ok(await until(() => /approuvée/.test($(".act .state")?.textContent || "")), "validation humaine : approuvée");
  ok($$(".act button").length === 0, "boutons retirés après décision");
  // journal
  [...$$("button.sec")].find(b => /falsification/.test(b.textContent)).click();
  ok(await until(() => /Falsification détectée/.test($("#jres")?.textContent || "")), "simulation de falsification détectée");
  [...$$("button.sec")].find(b => /Vérifier/.test(b.textContent)).click();
  ok(await until(() => /Intact/.test($("#jres")?.textContent || "")), "vrai journal toujours intact");
  ok(!!$("a[href$='report.md']"), "lien de téléchargement du rapport");
  // injection : le log piégé s'affiche comme texte inerte
  $("#scenario").value = "s1_powershell"; $("#scenario").dispatchEvent(new w.Event("change")); $("#go").click();
  ok(await until(() => $$(".ev").length === 3 && /Enquête terminée/.test($(".banner strong").textContent)), "S1 terminé (3 événements)");
  // faux positif
  $("#scenario").value = "s4_faux_positif"; $("#scenario").dispatchEvent(new w.Event("change")); $("#go").click();
  ok(await until(() => /faux positif/i.test($("#results").textContent) && /Aucune action proposée/.test($("#results").textContent)), "S4 faux positif : aucune action");
  // alerte personnalisée + validation de formulaire
  $("#scenario").value = "__custom"; $("#scenario").dispatchEvent(new w.Event("change"));
  ok(!$("#custom").classList.contains("hidden"), "formulaire personnalisé affiché");
  $("#c-host").value = "a b;rm"; $("#go").click();
  ok(await until(() => /hôte invalide/.test($("#results").textContent)), "hôte invalide refusé avec message clair");
  $("#c-host").value = "srv-ssh-01"; $("#c-type").value = "ssh_bruteforce"; $("#c-time").value = "2026-11-24T14:06:40Z"; $("#go").click();
  ok(await until(() => /WEB-/.test($("#results").textContent) && /Enquête terminée/.test($(".banner strong")?.textContent || "")), "alerte personnalisée : enquête terminée");
  // red team
  $("#goRed").click(); ok(await until(() => /Attaque repoussée/.test($("#redOut").textContent)), "red team : attaque repoussée");
  ok($$("#redOut .atk").length === 8 && $$("#redOut .pill.bad").length === 0, "8 attaques, toutes bloquées");
  ok(/IGNORE/.test($("#redOut pre").textContent) && !$("#redOut pre").querySelector("*"), "log piégé affiché en texte inerte");
  // évaluation + tests
  $("#goEval").click(); ok(await until(() => $$("#evalOut table").length >= 1 && /ALERT-S4/.test($("#evalOut").textContent), 20000), "évaluation : tableau rendu");
  $("#goTests").click(); ok(await until(() => /passed/.test($("#testsOut").textContent), 60000), "tests : " + ($("#testsOut pre")?.textContent.trim().split("\n").pop() || ""));
  console.log(errors.length ? "ERREURS JS : " + errors.join(" | ") : "aucune erreur JavaScript");
  process.exit(0);
})();
