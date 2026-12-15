//! Les icônes du rail, tracées comme celles de la maquette (grille 24 × 24, trait 1,5) : aucun fichier d'image.

use std::f32::consts::PI;

use eframe::egui::{Color32, CornerRadius, Painter, Pos2, Rect, Shape, Stroke, StrokeKind, vec2};

use crate::commandes::Rubrique;

const ECHELLE: f32 = 0.75;

pub fn rubrique(p: &Painter, centre: Pos2, r: Rubrique, couleur: Color32) {
    let s = ECHELLE;
    let o = centre - vec2(12.0 * s, 12.0 * s);
    let pt = |x: f32, y: f32| o + vec2(x * s, y * s);
    let st = Stroke::new(1.5, couleur);
    let ligne = |pts: &[(f32, f32)]| {
        p.add(Shape::line(pts.iter().map(|&(x, y)| pt(x, y)).collect(), st));
    };
    let arc_ellipse = |cx: f32, cy: f32, rx: f32, ry: f32, a0: f32, a1: f32| {
        let pts: Vec<Pos2> = (0..=16u8)
            .map(|i| {
                let a = a0 + (a1 - a0) * f32::from(i) / 16.0;
                pt(cx + rx * a.cos(), cy + ry * a.sin())
            })
            .collect();
        p.add(Shape::line(pts, st));
    };
    let arc = |cx, cy, rayon, a0, a1| arc_ellipse(cx, cy, rayon, rayon, a0, a1);
    let rect = |x: f32, y: f32, w: f32, h: f32| {
        p.rect_stroke(
            Rect::from_min_size(pt(x, y), vec2(w * s, h * s)),
            CornerRadius::same(1),
            st,
            StrokeKind::Middle,
        );
    };
    let bouclier = || {
        ligne(&[
            (12., 3.),
            (4.5, 6.),
            (4.5, 11.5),
            (6., 16.),
            (12., 21.),
            (18., 16.),
            (19.5, 11.5),
            (19.5, 6.),
            (12., 3.),
        ]);
    };
    match r {
        Rubrique::Accueil => {
            rect(3., 3., 7., 7.);
            rect(14., 3., 7., 7.);
            rect(3., 14., 7., 7.);
            rect(14., 14., 7., 7.);
        }
        Rubrique::Ordinateur => {
            rect(3., 4., 18., 12.);
            ligne(&[(8., 20.), (16., 20.)]);
            ligne(&[(12., 16.), (12., 20.)]);
        }
        Rubrique::Reseau => {
            arc(12., 19.5, 13.5, -PI * 0.78, -PI * 0.22);
            arc(12., 19.5, 9.0, -PI * 0.78, -PI * 0.22);
            arc(12., 19.5, 4.5, -PI * 0.78, -PI * 0.22);
        }
        Rubrique::Virus => {
            rect(8., 7., 8., 13.);
            ligne(&[(12., 11.), (12., 20.)]);
            ligne(&[(4., 13.), (8., 13.)]);
            ligne(&[(16., 13.), (20., 13.)]);
            arc(12., 7., 2., PI, 2. * PI);
        }
        Rubrique::Arnaques => {
            rect(3., 5., 18., 14.);
            ligne(&[(3.5, 7.), (12., 13.), (20.5, 7.)]);
        }
        Rubrique::Bloquer => {
            bouclier();
            ligne(&[(9.5, 9.5), (14.5, 14.5)]);
            ligne(&[(14.5, 9.5), (9.5, 14.5)]);
        }
        Rubrique::Donnees => {
            p.add(Shape::ellipse_stroke(pt(12., 5.5), vec2(7.5 * s, 2.5 * s), st));
            ligne(&[(4.5, 5.5), (4.5, 18.5)]);
            ligne(&[(19.5, 5.5), (19.5, 18.5)]);
            // Les deux courbes suivent la même ellipse que le dessus du cylindre.
            arc_ellipse(12., 12., 7.5, 2.5, 0., PI);
            arc_ellipse(12., 18.5, 7.5, 2.5, 0., PI);
        }
        Rubrique::Guide => {
            ligne(&[(12., 7.5), (12., 20.)]);
            ligne(&[(3.5, 5.), (9.5, 5.), (12., 7.5)]);
            ligne(&[(20.5, 5.), (14.5, 5.), (12., 7.5)]);
            ligne(&[(3.5, 5.), (3.5, 18.), (10., 18.), (12., 20.)]);
            ligne(&[(20.5, 5.), (20.5, 18.), (14., 18.), (12., 20.)]);
        }
        Rubrique::Depanner => {
            ligne(&[(5., 19.), (12., 12.)]);
            // egui place le trait du cercle à l’extérieur du rayon.
            p.circle_stroke(pt(15., 9.), 4.0 * s - st.width / 2.0, st);
        }
        Rubrique::Optimiser => {
            // Un cadran ouvert en bas (240 degrés), son aiguille vers la droite (« ça va vite ») et son moyeu : le
            // demi-cercle d'avant, à 18 points, se lisait comme un bol.
            arc(12., 14., 9., PI * 5. / 6., PI * 13. / 6.);
            ligne(&[(12., 14.), (16., 10.)]);
            p.circle_filled(pt(12., 14.), 1.6 * s, couleur);
        }
        Rubrique::Vanguard => {
            bouclier();
            ligne(&[(8.5, 9.), (12., 16.), (15.5, 9.)]);
        }
    }
}

/// Une coche (« ça va »), tracée : aucune des deux polices n'a le même signe.
pub fn coche(p: &Painter, r: Rect, couleur: Color32) {
    let pt = |x: f32, y: f32| r.min + vec2(x, y) * (r.width() / 24.0);
    p.add(Shape::line(
        vec![pt(5., 12.5), pt(9.5, 17.), pt(19., 7.5)],
        Stroke::new(1.8, couleur),
    ));
}

/// Les onze icônes sont dessinées dans une cellule de 18 points. La toile plus grande fait
/// apparaître un dépassement au lieu de le cacher. Le rail déplace le centre de 13 à 18 points.
#[test]
fn les_icones_tiennent_dans_leur_cellule() {
    use super::captures::Rendu;

    const COTE: u16 = 96;
    let mut ecarts = Vec::new();
    let mut rendu = Rendu::nouveau();
    for zoom in [1.0, 1.25, 1.5, 1.75, 2.0, 3.0] {
        rendu.ctx.set_pixels_per_point(zoom);
        for y in [13.0, 15.5, 18.0] {
            let centre = Pos2::new(16.0, y);
            for r in Rubrique::TOUTES {
                let toile = rendu.rendre([usize::from(COTE); 2], &[0.0, 0.1], |ui| {
                    let p = ui.painter();
                    p.rect_filled(ui.max_rect(), 0, Color32::BLACK);
                    rubrique(p, centre, r, Color32::WHITE);
                });
                assert_eq!(rendu.ctx.pixels_per_point().to_bits(), zoom.to_bits());
                // Un pixel appartient au trait quand celui-ci couvre au moins la moitié du pixel.
                let mut boite = Rect::NOTHING;
                for j in 0..COTE {
                    for i in 0..COTE {
                        if toile.pixel(usize::from(i), usize::from(j))[0] >= 128 {
                            let pixel = |k| f32::from(k) + 0.5;
                            boite.extend_with(Pos2::new(pixel(i), pixel(j)));
                        }
                    }
                }
                // Rester en pixels pour comparer les deux marges au demi-pixel près.
                let cellule = Rect::from_center_size(centre * zoom, vec2(18.0, 18.0) * zoom);
                let decentrage = (boite.center() - cellule.center()).abs().max_elem();
                if !boite.is_positive()
                    || !cellule.contains_rect(boite)
                    || (r == Rubrique::Depanner && decentrage > 0.5)
                {
                    ecarts.push(format!(
                        "{r:?} ×{zoom} {boite:?} dans {cellule:?}, écart {decentrage} px"
                    ));
                }
            }
        }
    }
    assert!(ecarts.is_empty(), "Icônes hors cadre ou loupe décentrée {ecarts:#?}");
}
