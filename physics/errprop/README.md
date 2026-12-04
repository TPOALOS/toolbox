# errprop

**The uncertainty of a result from the uncertainties of what you measured.** For lab reports: no more partial derivatives by
hand.

Give the formula and the measurements; errprop takes the partial derivatives exactly (automatic differentiation, not a numerical
guess), adds the contributions in quadrature, says which measurement adds most to the uncertainty, and rounds the result the way
lab reports do. One file, standard library only.

```
$ errprop "4*pi^2*L/T^2" L=1.20+-0.01 T=2.20+-0.02 --name g --unit "m/s^2" --mc --latex
g = 9.79 ± 0.20 m/s^2   (relative 2%)
  T         82.6% of the variance   dg/dT = -8.89822
  L         17.4% of the variance   dg/dL = 8.1567
Monte Carlo (20000 draws): 9.79 ± 0.20
g = (9.79 \pm 0.20)\,\mathrm{m/s^2}
```

Here the period T is worth measuring better: it gives 83% of the uncertainty.

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=physics/errprop          # or copy errprop.py
errprop "m*g*h" m=2.00+-0.02 g=9.81 h=1.50+-0.01             # g has no uncertainty here
errprop "sqrt(x^2 + y^2)" x=3.0±0.1 y=4.0±2%                  # ± or +-, an absolute or a relative uncertainty
errprop "a*b" a=1.234(5) b=2.0+-0.1 --json                   # 1.234(5) means 1.234 ± 0.005
```

Formulas use `+ - * /`, `^` or `**`, `pi`, `e`, and `sqrt exp ln log sin cos tan asin acos atan sinh cosh tanh abs`. Angles are in
radians. A comma works as a decimal point in the values.

## How it works

- The result is `f`, its uncertainty `σ_f = sqrt(Σ (∂f/∂x_i · σ_i)²)`: first-order propagation for **independent** measurements.
  Correlated measurements are not handled.
- `--mc` draws the measurements from normal distributions and reports the spread of the results. When it differs from the formula
  above by more than 10%, the formula is not linear enough over the uncertainties, and errprop says so: quote the Monte Carlo value.
- Rounding follows the Particle Data Group: when the first three digits of the uncertainty are 100 to 354, two significant digits are
  kept; 355 to 949, one; 950 to 999, it is rounded up to two (0.096 becomes 0.10). The value is rounded to the same decimal place.

In Python: `errprop.propagate("a*b", {"a": (2, 0.1), "b": (3, 0)})` returns the value, the uncertainty, the derivatives and the share
of each measurement.

Exit codes: 0 done, 2 usage error or a formula that cannot be evaluated.

MIT licensed.
