# unitcalc

**A calculator that knows units.** It converts, refuses to add a force to a mass, gives each result its unit, and has the
constants of physics. One file, standard library only.

```
$ unitcalc "72 km/h * 3 min in m"
3600 m   (length)
$ unitcalc "0.5 * 2 kg * (3 m/s)^2"
9 J   (energy, m^2 kg s^-2)
$ unitcalc "planck c / 500 nm in eV"
2.47968 eV   (energy)
$ unitcalc "G 5.972e24 kg / (6371 km)^2"
9.81997 m s^-2   (acceleration)
$ unitcalc "1/(qe^2/(4 pi eps0 hbar c))"
137.036
$ unitcalc "5 N + 3 kg"
unitcalc: error: cannot add force (m kg s^-2) and mass (kg)
```

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=physics/unitcalc          # or copy unitcalc.py
unitcalc "4.18 kJ/kg K * 2 kg * 10 K in kJ"
unitcalc "25 degC in K"
unitcalc --constants
unitcalc --units
```

## How to write it

- `in`, `to` or `->` converts: `1 atm in Torr`.
- Things side by side are multiplied **before** a division: `J/kg K` is `J/(kg K)`, as in GNU units. So `3 h 20 min` is a product;
  write `3 h + 20 min`.
- Powers: `m^2`, `m**2`, `m²`. Functions: `sqrt`, `exp`, `ln`, `log`, `sin`, `cos`, `tan`, `abs`. `sin` and the like take pure
  numbers or angles (`deg`, `rad`).
- **h is the hour** and **g is the gram**. The Planck constant is `planck`, standard gravity `g0`.
- `degC` and `degF` work only in a plain conversion such as `25 degC in K`, because a temperature on those scales has an offset; use
  `K` inside a calculation.

## Units and constants

All SI units with every prefix (from q to Q; `u`, `µ` and `μ` for micro), and L, t, eV, bar, cal, Wh, Da with prefixes. Without
prefixes: min, h, day, yr, u, atm, Torr, mmHg, psi, au, ly, pc, Å, inch, ft, yd, mi, nmi, lb, oz, mph, knot, rad, deg, rpm, %.

Constants (CODATA 2022; the first seven are exact): `c`, `planck`, `hbar`, `qe`, `kB`, `NA`, `R`, `g0`, `G`, `eps0`, `mu0`, `me`,
`mp`, `mn`, `sigma`, and the numbers `pi` and `e`.

Exit codes: 0 done, 2 usage error, unknown unit or dimensions that do not match.

MIT licensed.
