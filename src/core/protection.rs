//! Painel de protecao agregado (somente leitura, sem PowerShell pesado).
//!
//! A agregacao e uma funcao **pura**: recebe os estados ja coletados e devolve
//! a lista de indicadores. Assim o painel nunca bloqueia o frame e o teste
//! cobre a logica sem tocar o sistema.
use serde::{Deserialize, Serialize};

/// Estado semantico de um indicador.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    /// Tudo certo.
    Ok,
    /// Atencao (ex.: assinaturas velhas).
    Warn,
    /// Problema.
    Err,
    /// Sem informacao (nao verificado).
    Unknown,
}

impl Status {
    /// Rotulo curto em pt-BR.
    pub fn label(&self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::Warn => "Atenção",
            Status::Err => "Problema",
            Status::Unknown => "—",
        }
    }
}

/// Um indicador do painel de protecao.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionItem {
    /// Nome curto ("Defender", "Tron", ...).
    pub label: String,
    /// Valor curto ("assinaturas há 5 dias").
    pub valor: String,
    /// Estado semantico.
    pub status: Status,
}

/// Limite (em dias) a partir do qual as assinaturas do Defender ficam velhas.
pub const DEFENDER_DIAS_LIMITE: i64 = 3;

/// Entradas da agregacao (todas opcionais: `None` = "nao verificado").
#[derive(Debug, Clone, Default)]
pub struct ProtectionInputs {
    /// Idade das assinaturas do Defender (em dias). `None` = desconhecido.
    pub defender_dias: Option<i64>,
    /// Defender com protecao em tempo real ligada?
    pub defender_protecao: Option<bool>,
    /// Ha um TronScript rodando agora?
    pub tron_rodando: Option<bool>,
    /// Ultimo scan de jogo: (veredito, data).
    pub ultimo_scan: Option<(String, String)>,
    /// Numero de atualizacoes disponiveis (se ja houve verificacao).
    pub atualizacoes_disponiveis: Option<usize>,
    /// Houve verificacao de atualizacoes alguma vez?
    pub atualizacoes_verificadas: bool,
    /// Ha reinicio pendente?
    pub reinicio_pendente: Option<bool>,
}

/// Estado **coletado** do sistema (pode exigir I/O pesado).
///
/// A coleta e separada da agregacao de proposito: `collect_snapshot()` pode
/// chamar PowerShell (Defender / Tron rodando) e por isso **nunca** pode rodar
/// no thread da UI. A UI dispara a coleta em background e usa
/// [`ProtectionSnapshot::inputs`] + [`aggregate`] para montar o painel.
#[derive(Debug, Clone, Default)]
pub struct ProtectionSnapshot {
    /// Idade das assinaturas do Defender (em dias). `None` = desconhecido.
    pub defender_dias: Option<i64>,
    /// Defender com protecao em tempo real ligada?
    pub defender_protecao: Option<bool>,
    /// Ha um TronScript rodando agora?
    pub tron_rodando: Option<bool>,
    /// Ultimo scan de jogo: (veredito, data).
    pub ultimo_scan: Option<(String, String)>,
    /// Numero de atualizacoes disponiveis (se ja houve verificacao).
    pub atualizacoes_disponiveis: Option<usize>,
    /// Houve verificacao de atualizacoes alguma vez?
    pub atualizacoes_verificadas: bool,
    /// Ha reinicio pendente?
    pub reinicio_pendente: Option<bool>,
}

impl ProtectionSnapshot {
    /// Converte o estado coletado nas entradas da agregacao pura.
    pub fn inputs(&self) -> ProtectionInputs {
        ProtectionInputs {
            defender_dias: self.defender_dias,
            defender_protecao: self.defender_protecao,
            tron_rodando: self.tron_rodando,
            ultimo_scan: self.ultimo_scan.clone(),
            atualizacoes_disponiveis: self.atualizacoes_disponiveis,
            atualizacoes_verificadas: self.atualizacoes_verificadas,
            reinicio_pendente: self.reinicio_pendente,
        }
    }
}

/// Coleta o estado **pesado** do sistema para o painel de protecao.
///
/// **Cuidado:** esta funcao chama PowerShell (`Get-MpComputerStatus` e a busca
/// do Tron rodando) e por isso pode demorar varios segundos. Rodar sempre em
/// thread de background — nunca no thread da UI (o frame ficaria congelado).
///
/// A parte das atualizacoes (arquivo local `updates_last.json`) fica de fora de
/// proposito: e leitura barata e fica no thread da UI, no momento de montar o
/// painel.
pub fn collect_snapshot() -> ProtectionSnapshot {
    let mut snap = ProtectionSnapshot::default();

    // Defender (pesado: PowerShell).
    let defender = crate::core::windows_tools::defender_status();
    snap.defender_dias = defender.get("SignatureAgeDays").and_then(|v| v.as_i64());
    if snap.defender_dias == Some(-1) {
        snap.defender_dias = None;
    }
    snap.defender_protecao = defender
        .get("RealTimeProtectionEnabled")
        .and_then(|v| v.as_bool());

    // Tron rodando (pesado: PowerShell).
    snap.tron_rodando = Some(crate::core::tron::other_tron_running().is_some());

    // Ultimo scan de jogo (leitura do SQLite).
    snap.ultimo_scan = crate::core::scanners::list_scans(&crate::core::paths::state_db_path(), 1)
        .into_iter()
        .next()
        .map(|r| {
            (
                r.verdict.clone(),
                r.started_at.chars().take(10).collect::<String>(),
            )
        });

    snap
}

/// Formata "1 dia" / "N dias" (plural correto).
pub fn dias(n: i64) -> String {
    if n == 1 {
        "1 dia".to_string()
    } else {
        format!("{n} dias")
    }
}

/// Estado do painel exibido na UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanelState {
    /// A coleta em background ainda nao devolveu nada.
    Verificando,
    /// Dados prontos (pode ser uma lista vazia de indicadores).
    Pronto(Vec<ProtectionItem>),
}

/// Decide o que o painel mostra: enquanto a coleta em background nao terminou,
/// mostra "verificando…" em vez de um painel vazio (ou de dados velhos).
pub fn panel_state(items: &[ProtectionItem], carregando: bool) -> PanelState {
    if items.is_empty() && carregando {
        PanelState::Verificando
    } else {
        PanelState::Pronto(items.to_vec())
    }
}

/// Agrega os indicadores do painel de protecao.
///
/// `None` vira "nao verificado" (nunca um "OK" falso).
pub fn aggregate(inp: &ProtectionInputs) -> Vec<ProtectionItem> {
    let mut out: Vec<ProtectionItem> = Vec::new();

    // Defender
    match inp.defender_dias {
        Some(d) if d > DEFENDER_DIAS_LIMITE => out.push(ProtectionItem {
            label: "Defender".into(),
            valor: format!("assinaturas há {}", dias(d)),
            status: Status::Warn,
        }),
        Some(d) => {
            let mut valor = format!("assinaturas há {}", dias(d));
            if inp.defender_protecao == Some(false) {
                valor.push_str(" · proteção em tempo real desligada");
                out.push(ProtectionItem {
                    label: "Defender".into(),
                    valor,
                    status: Status::Err,
                });
            } else {
                out.push(ProtectionItem {
                    label: "Defender".into(),
                    valor,
                    status: Status::Ok,
                });
            }
        }
        None => out.push(ProtectionItem {
            label: "Defender".into(),
            valor: "não verificado".into(),
            status: Status::Unknown,
        }),
    }

    // Tron
    match inp.tron_rodando {
        Some(true) => out.push(ProtectionItem {
            label: "Tron".into(),
            valor: "em execução".into(),
            status: Status::Ok,
        }),
        Some(false) => out.push(ProtectionItem {
            label: "Tron".into(),
            valor: "parado".into(),
            status: Status::Unknown,
        }),
        None => out.push(ProtectionItem {
            label: "Tron".into(),
            valor: "não detectado".into(),
            status: Status::Unknown,
        }),
    }

    // Jogos (ultimo scan)
    match &inp.ultimo_scan {
        Some((veredito, data)) => {
            let v = veredito.to_lowercase();
            let status = if v.contains("amea") {
                Status::Err
            } else if v.contains("suspe") {
                Status::Warn
            } else if v.contains("limpo") {
                Status::Ok
            } else {
                Status::Unknown
            };
            out.push(ProtectionItem {
                label: "Jogos".into(),
                valor: format!("{veredito} · {data}"),
                status,
            });
        }
        None => out.push(ProtectionItem {
            label: "Jogos".into(),
            valor: "nenhum scan".into(),
            status: Status::Unknown,
        }),
    }

    // Atualizacoes
    if !inp.atualizacoes_verificadas {
        out.push(ProtectionItem {
            label: "Atualizações".into(),
            valor: "não verificado".into(),
            status: Status::Unknown,
        });
    } else {
        let n = inp.atualizacoes_disponiveis.unwrap_or(0);
        out.push(ProtectionItem {
            label: "Atualizações".into(),
            valor: if n == 0 {
                "em dia".to_string()
            } else if n == 1 {
                "1 atualização disponível".to_string()
            } else {
                format!("{n} atualizações disponíveis")
            },
            status: if n == 0 { Status::Ok } else { Status::Warn },
        });
    }

    // Sistema (reinicio pendente)
    match inp.reinicio_pendente {
        Some(true) => out.push(ProtectionItem {
            label: "Sistema".into(),
            valor: "reinício pendente".into(),
            status: Status::Warn,
        }),
        Some(false) => out.push(ProtectionItem {
            label: "Sistema".into(),
            valor: "sem reinício pendente".into(),
            status: Status::Ok,
        }),
        None => out.push(ProtectionItem {
            label: "Sistema".into(),
            valor: "não verificado".into(),
            status: Status::Unknown,
        }),
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plural_correto_de_dias() {
        assert_eq!(dias(0), "0 dias");
        assert_eq!(dias(1), "1 dia");
        assert_eq!(dias(5), "5 dias");
    }

    #[test]
    fn assinaturas_velhas_viram_atencao() {
        let inp = ProtectionInputs {
            defender_dias: Some(5),
            ..Default::default()
        };
        let itens = aggregate(&inp);
        let d = itens.iter().find(|i| i.label == "Defender").unwrap();
        assert_eq!(d.status, Status::Warn);
        assert!(d.valor.contains("5 dias"), "valor: {}", d.valor);

        let inp2 = ProtectionInputs {
            defender_dias: Some(1),
            ..Default::default()
        };
        let itens2 = aggregate(&inp2);
        let d2 = itens2.iter().find(|i| i.label == "Defender").unwrap();
        assert_eq!(d2.status, Status::Ok);
        assert!(d2.valor.contains("1 dia"), "valor: {}", d2.valor);
    }

    #[test]
    fn sem_informacao_fica_desconhecido_e_nao_ok() {
        let itens = aggregate(&ProtectionInputs::default());
        assert!(itens.iter().all(|i| i.status == Status::Unknown));
        assert!(itens
            .iter()
            .any(|i| i.label == "Atualizações" && i.valor == "não verificado"));
        assert!(itens
            .iter()
            .any(|i| i.label == "Jogos" && i.valor == "nenhum scan"));
    }

    #[test]
    fn atualizacoes_e_reinicio_mudam_o_estado() {
        let inp = ProtectionInputs {
            atualizacoes_verificadas: true,
            atualizacoes_disponiveis: Some(1),
            reinicio_pendente: Some(true),
            ultimo_scan: Some(("Ameaça".into(), "2026-12-19".into())),
            ..Default::default()
        };
        let itens = aggregate(&inp);
        let upd = itens.iter().find(|i| i.label == "Atualizações").unwrap();
        assert_eq!(upd.status, Status::Warn);
        assert!(upd.valor.contains("1 atualização"), "valor: {}", upd.valor);
        let sis = itens.iter().find(|i| i.label == "Sistema").unwrap();
        assert_eq!(sis.status, Status::Warn);
        let jog = itens.iter().find(|i| i.label == "Jogos").unwrap();
        assert_eq!(jog.status, Status::Err);
    }

    #[test]
    fn snapshot_vira_entradas_sem_perder_informacao() {
        let snap = ProtectionSnapshot {
            defender_dias: Some(2),
            defender_protecao: Some(true),
            tron_rodando: Some(false),
            ultimo_scan: Some(("Limpo".into(), "2026-12-20".into())),
            atualizacoes_disponiveis: Some(0),
            atualizacoes_verificadas: true,
            reinicio_pendente: Some(false),
        };
        let inp = snap.inputs();
        assert_eq!(inp.defender_dias, Some(2));
        assert_eq!(inp.tron_rodando, Some(false));
        assert_eq!(inp.ultimo_scan.as_ref().unwrap().0, "Limpo");
        assert!(inp.atualizacoes_verificadas);
        let itens = aggregate(&inp);
        let d = itens.iter().find(|i| i.label == "Defender").unwrap();
        assert_eq!(d.status, Status::Ok);
        let a = itens.iter().find(|i| i.label == "Atualizações").unwrap();
        assert_eq!(a.valor, "em dia");
    }

    #[test]
    fn painel_mostra_verificando_ate_a_primeira_coleta() {
        // Sem dados e com carga em andamento: "verificando…" (nada de painel vazio).
        assert_eq!(panel_state(&[], true), PanelState::Verificando);
        // Ja veio dado: mostra o painel.
        let itens = aggregate(&ProtectionInputs::default());
        assert_eq!(panel_state(&itens, true), PanelState::Pronto(itens.clone()));
        // Sem carga e sem dados: painel pronto (vazio) — sem spinner eterno.
        assert_eq!(panel_state(&[], false), PanelState::Pronto(vec![]));
    }
}
