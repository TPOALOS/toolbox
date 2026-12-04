# fitlab

**Fit a line or a curve to measured data, with the uncertainties of the parameters.** For lab work: read the CSV, fit, get each
parameter with its uncertainty, chi-squared and its probability, and a plot. One file, standard library only.

```
$ fitlab fall.csv --x t --y v --yerr dv --plot fit.svg
v = a + b t    (10 points, weighted by the uncertainties)
  a    = 0.100 ± 0.034
  b    = 9.83 ± 0.06
chi2 = 2.987 for 8 degrees of freedom, chi2/dof = 0.373, probability 0.935
R^2 = 0.999906
drawn to fit.svg
```

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=physics/fitlab          # or copy fitlab.py
fitlab data.csv --x t --y v --yerr dv                       # each y with its own uncertainty
fitlab data.csv --x t --y v --sigma 0.05                    # one uncertainty for all
fitlab decay.csv --x t --y N --yerr dN --model exp --plot decay.svg
fitlab data.csv --x 1 --y 2 --model poly2 --json            # columns by number
```

Models: `linear` (a + b x), `proportional` (b x), `poly2` to `poly5` (also `quadratic`), `exp` (a e^(b x)), `power` (a x^b).
CSV files may use commas, semicolons or tabs; with semicolons, a comma is a decimal point.

## What the numbers mean

- **With uncertainties** (`--yerr` or `--sigma`) the fit is weighted by 1/σ². The parameter uncertainties come from the covariance
  matrix. **chi2/dof** near 1 means the points scatter as much as their uncertainties say; the **probability** is the chance of a
  chi-squared at least this large if the model and the uncertainties are right. Below 0.01 the model or the uncertainties are
  probably wrong; above 0.99 the uncertainties are probably too large. fitlab says so.
- **Without uncertainties** every point counts the same, and the uncertainties of the parameters are taken from the scatter of the
  points around the fit. There is no chi-squared then.
- **R²** is the share of the variation of y that the model explains.
- When two parameters are correlated by more than 0.9 (a line far from x = 0, for example), fitlab says so.

Linear models are solved with a Householder QR decomposition; `exp` and `power` with Levenberg-Marquardt, starting from a fit of
their logarithms. Uncertainties in x are not taken into account.

The plot is an SVG file with the points, their error bars, the fitted curve and the parameters.

Exit codes: 0 done, 1 the fit did not converge, 2 usage error or unusable data.

MIT licensed.
