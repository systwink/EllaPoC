# EllaPoC
a rootkit framework for Windows 10/11

supports on win 10-11 all builds 
supports x64 only 

*tested versions

- 1022H2(bugcheck occurs randomly CRITICAL_STRUCTURAL_DAMAGE)
- 1126H2(no know bugchecks besides the reference count from elevating non PopKernEL processes

- PopKernEL must be installed in \ProgramFiles\Ella 

pte editor/phys r/w is messed up 

popkernel is usermode client
ella is driver 

will load under HVCI if test mode is on

use only on systems ur authorized to do so
 
how to remove? 

- soft disable the driver in PopKernEL (Protection->Disable Soft-Protection, then delete the reg key and .sys file(in system32/drivers
